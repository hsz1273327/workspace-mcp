package security

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPathGuardTraversalAndCanonicalAllowlist(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()

	ghAlpha := filepath.Join(root, "github.com", "org", "alpha")
	giteaAlpha := filepath.Join(root, "gitea.example.com", "team", "alpha")
	ghBeta := filepath.Join(root, "github.com", "other", "beta")
	for _, dir := range []string{ghAlpha, giteaAlpha, ghBeta} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	escapeLink := filepath.Join(ghAlpha, "escape")
	if err := os.Symlink(outside, escapeLink); err != nil {
		t.Skipf("symlink creation not supported: %v", err)
	}

	if _, err := NewPathGuard(root, []string{"github.com/org/alpha/extra"}); err == nil {
		t.Fatal("expected allowed_projects entry with >3 segments to be rejected")
	}

	guard, err := NewPathGuard(root, []string{"github.com/org/alpha", "gitea.example.com/team"})
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	// Exact 3-segment repository match
	resolved, err := guard.Resolve("github.com/org/alpha/newfile.txt")
	if err != nil {
		t.Fatalf("expected valid non-existent file inside github.com/org/alpha to succeed: %v", err)
	}
	if got := guard.ProjectID(resolved); got != "github.com/org/alpha" {
		t.Fatalf("expected ProjectID github.com/org/alpha, got %q", got)
	}

	// Group-level prefix allowlist permits concrete repos under gitea.example.com/team
	if _, err := guard.Resolve("gitea.example.com/team/alpha/main.go"); err != nil {
		t.Fatalf("expected group-level allowlist to permit gitea.example.com/team/alpha: %v", err)
	}

	// Parent directories (root, host, host/owner) must be rejected when allowlist is active
	for _, parent := range []string{"", ".", root, "github.com", "github.com/org", "gitea.example.com/team"} {
		if _, err := guard.Resolve(parent); err == nil {
			t.Fatalf("expected parent path %q to be rejected when allowed_projects is configured", parent)
		}
	}

	if _, err := guard.Resolve("github.com/org/alpha/../../../../etc/passwd"); err == nil {
		t.Fatal("expected .. traversal to be rejected")
	}
	if _, err := guard.Resolve("github.com/org/alpha/escape/secret.txt"); err == nil {
		t.Fatal("expected symlink escape outside root to be rejected")
	}
	if _, err := guard.Resolve("github.com/other/beta/file.txt"); err == nil {
		t.Fatal("expected disallowed project github.com/other/beta to be rejected")
	}
}

func TestOutputProcessorEnvFilterAndTruncation(t *testing.T) {
	logDir := t.TempDir()
	proc := NewOutputProcessor(logDir, 64, []string{"TOKEN", "SECRET"})

	filtered := proc.FilterEnv([]string{
		"PATH=/usr/bin",
		"GITHUB_TOKEN=ghp_123456",
		"API_SECRET=xyz",
		"HOME=/home/user",
	})
	if len(filtered) != 2 {
		t.Fatalf("expected 2 non-sensitive env vars, got %v", filtered)
	}

	payload := []byte(strings.Repeat("abcdefghij", 20))
	inline, truncated, logPath, err := proc.Process("task-01", payload)
	if err != nil {
		t.Fatalf("Process failed: %v", err)
	}
	if !truncated {
		t.Fatal("expected output to be truncated")
	}
	if logPath == "" {
		t.Fatal("expected non-empty logPath")
	}
	if !strings.Contains(inline, "truncated") {
		t.Errorf("expected truncation marker in inline output: %q", inline)
	}
	saved, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read saved log: %v", err)
	}
	if string(saved) != string(payload) {
		t.Error("saved log content mismatch")
	}
}

func TestCFJWTVerifierMiddleware(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}

	const kid = "test-kid-1"
	const audience = "workspace-mcp-aud"

	var failJWKS atomic.Bool
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		if failJWKS.Load() {
			http.Error(w, "jwks unavailable", http.StatusServiceUnavailable)
			return
		}
		eBytes := big.NewInt(int64(privKey.E)).Bytes()
		resp := jwksResponse{
			Keys: []jwkKey{
				{
					Kid: kid,
					Kty: "RSA",
					Alg: "RS256",
					N:   base64.RawURLEncoding.EncodeToString(privKey.N.Bytes()),
					E:   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer jwksSrv.Close()
	serverURL := jwksSrv.URL

	currentNow := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	verifier, err := NewCFJWTVerifier(AuthOptions{
		LocalDevBypass:      false,
		TeamDomain:          serverURL,
		Audience:            audience,
		ClockSkew:           time.Minute,
		JWKSRefreshInterval: time.Hour,
		HTTPClient:          jwksSrv.Client(),
		Now:                 func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}

	signJWT := func(claims map[string]any) string {
		t.Helper()
		hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid})
		clmJSON, _ := json.Marshal(claims)
		h := base64.RawURLEncoding.EncodeToString(hdrJSON)
		c := base64.RawURLEncoding.EncodeToString(clmJSON)
		signingInput := h + "." + c
		digest := sha256.Sum256([]byte(signingInput))
		sig, signErr := rsa.SignPKCS1v15(rand.Reader, privKey, crypto.SHA256, digest[:])
		if signErr != nil {
			t.Fatalf("sign jwt: %v", signErr)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Valid token
	validToken := signJWT(map[string]any{
		"iss": serverURL,
		"aud": []string{audience},
		"exp": currentNow.Add(10 * time.Minute).Unix(),
		"nbf": currentNow.Add(-1 * time.Minute).Unix(),
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	req.Header.Set(cfAccessHeader, validToken)
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid token, got %d", rec.Code)
	}

	// Missing header
	reqMissing := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	recMissing := httptest.NewRecorder()
	protected.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing token, got %d", recMissing.Code)
	}

	// Expired token
	expiredToken := signJWT(map[string]any{
		"iss": serverURL,
		"aud": []string{audience},
		"exp": currentNow.Add(-5 * time.Minute).Unix(),
	})
	reqExp := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqExp.Header.Set(cfAccessHeader, expiredToken)
	recExp := httptest.NewRecorder()
	protected.ServeHTTP(recExp, reqExp)
	if recExp.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired token, got %d", recExp.Code)
	}

	// Wrong audience
	wrongAudToken := signJWT(map[string]any{
		"iss": serverURL,
		"aud": []string{"other-aud"},
		"exp": currentNow.Add(10 * time.Minute).Unix(),
	})
	reqAud := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqAud.Header.Set(cfAccessHeader, wrongAudToken)
	recAud := httptest.NewRecorder()
	protected.ServeHTTP(recAud, reqAud)
	if recAud.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong audience, got %d", recAud.Code)
	}

	// Stale JWKS beyond 2x refresh interval must fail closed when refresh fails
	failJWKS.Store(true)
	currentNow = currentNow.Add(3 * time.Hour)
	freshExpToken := signJWT(map[string]any{
		"iss": serverURL,
		"aud": []string{audience},
		"exp": currentNow.Add(10 * time.Minute).Unix(),
	})
	reqStale := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqStale.Header.Set(cfAccessHeader, freshExpToken)
	recStale := httptest.NewRecorder()
	protected.ServeHTTP(recStale, reqStale)
	if recStale.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 fail-closed when JWKS is stale beyond grace window, got %d", recStale.Code)
	}
}
