package security

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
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

	if _, err := NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/alpha/extra"})); err == nil {
		t.Fatal("expected allowed_projects entry with >3 segments to be rejected")
	}

	guard, err := NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/alpha", "gitea.example.com/team"}))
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
		resp := map[string]any{
			"keys": []map[string]string{
				{
					"kid": kid,
					"kty": "RSA",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(privKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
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

func TestOAuthVerifierDiscoveryRS256ES256AndAllowlist(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}

	const rsaKid = "rsa-kid-1"
	const ecKid = "ec-kid-1"
	const audience = "gemini-client-id"
	const publicURL = "https://mcp.example.com"

	var serverURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"jwks_uri": serverURL + "/oauth/jwks",
		})
	})
	mux.HandleFunc("/oauth/jwks", func(w http.ResponseWriter, _ *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.E)).Bytes()
		resp := map[string]any{
			"keys": []map[string]string{
				{
					"kid": rsaKid,
					"kty": "RSA",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
				{
					"kid": ecKid,
					"kty": "EC",
					"alg": "ES256",
					"crv": "P-256",
					"x":   base64.RawURLEncoding.EncodeToString(ecKey.X.Bytes()),
					"y":   base64.RawURLEncoding.EncodeToString(ecKey.Y.Bytes()),
				},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	serverURL = srv.URL

	currentNow := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	verifier, err := NewOAuthVerifier(OAuthOptions{
		PublicURL:           publicURL,
		Issuer:              serverURL,
		Audience:            audience,
		AllowedEmails:       []string{"Owner@Example.com"},
		AllowedSubjects:     []string{"sub-owner-1"},
		ClockSkew:           time.Minute,
		JWKSRefreshInterval: time.Hour,
		HTTPClient:          srv.Client(),
		Now:                 func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}

	signRS256 := func(claims map[string]any) string {
		t.Helper()
		hdrJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": rsaKid})
		clmJSON, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
		digest := sha256.Sum256([]byte(signingInput))
		sig, signErr := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
		if signErr != nil {
			t.Fatalf("sign rs256: %v", signErr)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	signES256 := func(claims map[string]any) string {
		t.Helper()
		hdrJSON, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": ecKid})
		clmJSON, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(clmJSON)
		digest := sha256.Sum256([]byte(signingInput))
		r, s, signErr := ecdsa.Sign(rand.Reader, ecKey, digest[:])
		if signErr != nil {
			t.Fatalf("sign es256: %v", signErr)
		}
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Missing token -> 401 with WWW-Authenticate resource_metadata
	reqMissing := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	recMissing := httptest.NewRecorder()
	protected.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for missing bearer token, got %d", recMissing.Code)
	}
	wantWWWAuth := `Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"`
	if got := recMissing.Header().Get("WWW-Authenticate"); got != wantWWWAuth {
		t.Fatalf("unexpected WWW-Authenticate header: got %q, want %q", got, wantWWWAuth)
	}

	// 2. Valid RS256 token with allowlisted email (case-insensitive) -> 200
	validEmailTok := signRS256(map[string]any{
		"iss":            serverURL,
		"aud":            audience,
		"sub":            "other-sub",
		"email":          "owner@example.com",
		"email_verified": true,
		"exp":            currentNow.Add(10 * time.Minute).Unix(),
	})
	reqEmail := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqEmail.Header.Set("Authorization", "Bearer "+validEmailTok)
	recEmail := httptest.NewRecorder()
	protected.ServeHTTP(recEmail, reqEmail)
	if recEmail.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted email, got %d", recEmail.Code)
	}

	// 3. Valid ES256 token with allowlisted subject -> 200
	validSubTok := signES256(map[string]any{
		"iss": serverURL,
		"aud": audience,
		"sub": "sub-owner-1",
		"exp": currentNow.Add(10 * time.Minute).Unix(),
	})
	reqSub := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqSub.Header.Set("Authorization", "Bearer "+validSubTok)
	recSub := httptest.NewRecorder()
	protected.ServeHTTP(recSub, reqSub)
	if recSub.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowlisted ES256 subject, got %d", recSub.Code)
	}

	// 4. Valid signature/aud/iss but non-allowlisted user -> 403 Forbidden
	otherUserTok := signRS256(map[string]any{
		"iss":            serverURL,
		"aud":            audience,
		"sub":            "stranger-sub",
		"email":          "stranger@example.com",
		"email_verified": true,
		"exp":            currentNow.Add(10 * time.Minute).Unix(),
	})
	reqForbidden := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqForbidden.Header.Set("Authorization", "Bearer "+otherUserTok)
	recForbidden := httptest.NewRecorder()
	protected.ServeHTTP(recForbidden, reqForbidden)
	if recForbidden.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-allowlisted user, got %d", recForbidden.Code)
	}

	// 5. Unverified email must be rejected with 403 even if email matches
	unverifiedTok := signRS256(map[string]any{
		"iss":            serverURL,
		"aud":            audience,
		"sub":            "unverified-sub",
		"email":          "owner@example.com",
		"email_verified": false,
		"exp":            currentNow.Add(10 * time.Minute).Unix(),
	})
	reqUnverified := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqUnverified.Header.Set("Authorization", "Bearer "+unverifiedTok)
	recUnverified := httptest.NewRecorder()
	protected.ServeHTTP(recUnverified, reqUnverified)
	if recUnverified.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified email, got %d", recUnverified.Code)
	}

	// 6. Missing email_verified claim must also be rejected with 403 when authorizing via allowed_emails
	missingVerifiedTok := signRS256(map[string]any{
		"iss":   serverURL,
		"aud":   audience,
		"sub":   "missing-verified-sub",
		"email": "owner@example.com",
		"exp":   currentNow.Add(10 * time.Minute).Unix(),
	})
	reqMissingVer := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqMissingVer.Header.Set("Authorization", "Bearer "+missingVerifiedTok)
	recMissingVer := httptest.NewRecorder()
	protected.ServeHTTP(recMissingVer, reqMissingVer)
	if recMissingVer.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for missing email_verified, got %d", recMissingVer.Code)
	}
}

func TestValidateDiscoveredJWKSURL(t *testing.T) {
	if err := validateDiscoveredJWKSURL("https://accounts.google.com", "https://www.googleapis.com/oauth2/v3/certs"); err != nil {
		t.Fatalf("expected https jwks_uri to succeed, got: %v", err)
	}
	if err := validateDiscoveredJWKSURL("https://accounts.google.com", "http://www.googleapis.com/oauth2/v3/certs"); err == nil {
		t.Fatal("expected non-HTTPS jwks_uri for HTTPS issuer to be rejected")
	}
	if err := validateDiscoveredJWKSURL("http://127.0.0.1:8080", "http://127.0.0.1:8080/jwks"); err != nil {
		t.Fatalf("expected loopback http jwks_uri for loopback test issuer to succeed, got: %v", err)
	}
	if err := validateDiscoveredJWKSURL("http://127.0.0.1:8080", "http://evil.example.com/jwks"); err == nil {
		t.Fatal("expected non-loopback http jwks_uri to be rejected")
	}
}

func TestPathGuardWorkspaceAliasResolution(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "hsz1273327", "openkatsura")
	otherDir := filepath.Join(root, "github.com", "other", "blocked")
	for _, d := range []string{filepath.Join(repoDir, "src"), otherDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	alias := WorkspaceAlias("github.com/hsz1273327/openkatsura")
	if !strings.HasPrefix(alias, "ws_") || strings.Contains(alias, ".") || strings.Contains(alias, "/") {
		t.Fatalf("expected dot-free ws_ alias, got %q", alias)
	}
	if alias != WorkspaceAlias("github.com/hsz1273327/openkatsura") {
		t.Fatal("expected deterministic alias")
	}

	guard, err := NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/hsz1273327"}))
	if err != nil {
		t.Fatal(err)
	}

	resolved, err := guard.Resolve(alias + "/src/app.go")
	if err != nil {
		t.Fatalf("Resolve via alias failed: %v", err)
	}
	if got := guard.ProjectID(resolved); got != "github.com/hsz1273327/openkatsura" {
		t.Fatalf("unexpected ProjectID via alias: %q", got)
	}

	proj, err := guard.ResolveProject(alias)
	if err != nil || proj != "github.com/hsz1273327/openkatsura" {
		t.Fatalf("ResolveProject(%q) = (%q, %v)", alias, proj, err)
	}

	// Traversal out of alias must still be rejected
	if _, err := guard.Resolve(alias + "/../../../../etc/passwd"); err == nil {
		t.Fatal("expected traversal via alias to be rejected")
	}

	// Disallowed repo alias must be rejected by allowed_projects
	blockedAlias := WorkspaceAlias("github.com/other/blocked")
	if _, err := guard.Resolve(blockedAlias); err == nil {
		t.Fatal("expected disallowed alias to be rejected")
	}
	if _, err := guard.ResolveProject(blockedAlias); err == nil {
		t.Fatal("expected ResolveProject to reject disallowed alias")
	}

	// Unknown alias must fail clearly
	if _, err := guard.Resolve("ws_nonexistent_000000"); err == nil {
		t.Fatal("expected unknown alias to be rejected")
	}
}

func TestCleanTerminalOutput(t *testing.T) {
	raw := "\x1b[32mCloning into 'repo'...\x1b[0m\r\n" +
		"Receiving objects:   1% (1/100)\rReceiving objects:  50% (50/100)\rReceiving objects: 100% (100/100), done.\n" +
		"\x1b]0;window title\x07Resolving deltas: 10%\rResolving deltas: 100%, done.\n"
	got := CleanTerminalOutput(raw)
	want := "Cloning into 'repo'...\nReceiving objects: 100% (100/100), done.\nResolving deltas: 100%, done.\n"
	if got != want {
		t.Fatalf("CleanTerminalOutput mismatch:\ngot:  %q\nwant: %q", got, want)
	}
}

func TestJWKSUnknownKidRefreshCooldown(t *testing.T) {
	var fetches atomic.Int32
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	verifier, err := NewOAuthVerifier(OAuthOptions{
		PublicURL:           "https://mcp.example.com",
		Issuer:              "https://idp.example.com",
		JWKSURL:             jwksSrv.URL,
		Audience:            "test-aud",
		AllowedSubjects:     []string{"user-1"},
		JWKSRefreshInterval: time.Minute,
		HTTPClient:          jwksSrv.Client(),
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}

	for i := 0; i < 10; i++ {
		_, err := verifier.getKey(context.Background(), "unknown-kid-"+strconv.Itoa(i))
		if err == nil {
			t.Fatalf("expected error for unknown kid")
		}
	}
	if got := fetches.Load(); got != 1 {
		t.Fatalf("expected exactly 1 JWKS fetch within cooldown window, got %d", got)
	}
}

func TestOAuthOpaqueTokenRateLimit(t *testing.T) {
	var userInfoCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/tokeninfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"aud": "https://mcp.example.com", "sub": "user-1"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		userInfoCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	verifier, err := NewOAuthVerifier(OAuthOptions{
		PublicURL:       "https://mcp.example.com",
		Issuer:          "https://idp.example.com",
		Audience:        "https://mcp.example.com",
		UserInfoURL:     idp.URL + "/userinfo",
		TokenInfoURL:    idp.URL + "/tokeninfo",
		OpaqueTokenMode: "userinfo",
		AllowedSubjects: []string{"user-1"},
		HTTPClient:      idp.Client(),
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}

	h := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for i := 0; i < opaqueRateLimitPerWindow; i++ {
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		req.Header.Set("Authorization", "Bearer opaque-token-"+strconv.Itoa(i))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("request %d: expected 401, got %d", i, rec.Code)
		}
	}
	// Next uncached opaque token from same IP must be rate-limited (429) without calling IdP.
	req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	req.Header.Set("Authorization", "Bearer opaque-token-overflow")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests on overflow, got %d", rec.Code)
	}
	if got := userInfoCalls.Load(); got != opaqueRateLimitPerWindow {
		t.Fatalf("expected IdP calls capped at %d, got %d", opaqueRateLimitPerWindow, got)
	}
}

func TestOAuthOpaqueRateLimitRespectsTrustedProxiesAndMultiAuth(t *testing.T) {
	var userInfoCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/tokeninfo", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"aud": "https://mcp.example.com", "sub": "user-1"})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		userInfoCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
	})
	idp := httptest.NewServer(mux)
	defer idp.Close()

	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	verifier, err := NewOAuthVerifier(OAuthOptions{
		PublicURL:       "https://mcp.example.com",
		Issuer:          "https://idp.example.com",
		Audience:        "https://mcp.example.com",
		UserInfoURL:     idp.URL + "/userinfo",
		TokenInfoURL:    idp.URL + "/tokeninfo",
		OpaqueTokenMode: "userinfo",
		AllowedSubjects: []string{"user-1"},
		TrustedProxies:  []string{"172.16.0.0/12"},
		ClientIPHeader:  "CF-Connecting-IP",
		HTTPClient:      idp.Client(),
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}

	cf, err := NewCFJWTVerifier(AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	multi, err := NewMultiAuthVerifier(cf, verifier)
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}

	h := multi.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Exhaust bucket for client A behind trusted proxy 172.18.0.2.
	for i := 0; i < opaqueRateLimitPerWindow; i++ {
		req := httptest.NewRequest(http.MethodGet, "/mcp", nil)
		req.RemoteAddr = "172.18.0.2:44321"
		req.Header.Set("CF-Connecting-IP", "198.51.100.1")
		req.Header.Set("Authorization", "Bearer opaque-a-"+strconv.Itoa(i))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("client A request %d: expected 401, got %d", i, rec.Code)
		}
	}
	// Client A overflow -> 429.
	reqOverflow := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	reqOverflow.RemoteAddr = "172.18.0.2:44322"
	reqOverflow.Header.Set("CF-Connecting-IP", "198.51.100.1")
	reqOverflow.Header.Set("Authorization", "Bearer opaque-a-overflow")
	recOverflow := httptest.NewRecorder()
	h.ServeHTTP(recOverflow, reqOverflow)
	if recOverflow.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 for client A overflow, got %d", recOverflow.Code)
	}

	// Client B behind the same trusted proxy must have its own bucket (gets 401, not 429).
	reqB := httptest.NewRequest(http.MethodGet, "/mcp", nil)
	reqB.RemoteAddr = "172.18.0.2:44323"
	reqB.Header.Set("CF-Connecting-IP", "198.51.100.2")
	reqB.Header.Set("Authorization", "Bearer opaque-b-0")
	recB := httptest.NewRecorder()
	h.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for independent client B behind trusted proxy, got %d", recB.Code)
	}
	if got := userInfoCalls.Load(); got != opaqueRateLimitPerWindow+1 {
		t.Fatalf("expected %d IdP calls, got %d", opaqueRateLimitPerWindow+1, got)
	}
}

func TestPathGuardRejectsReservedReviewWorktree(t *testing.T) {
	root := t.TempDir()
	reviewDir := filepath.Join(root, reviewWorktreeDirName, "rev-1")
	if err := os.MkdirAll(reviewDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reviewDir, "secret.txt"), []byte("isolated review snapshot"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	for _, target := range []string{
		filepath.Join(reviewDir, "secret.txt"),
		reviewWorktreeDirName + "/rev-1/secret.txt",
		reviewWorktreeDirName,
	} {
		if _, err := guard.Resolve(target); err == nil || !strings.Contains(err.Error(), "reserved review worktree") {
			t.Fatalf("expected Resolve(%q) to reject reserved review worktree, got: %v", target, err)
		}
	}
	if got := guard.ProjectID(filepath.Join(reviewDir, "secret.txt")); got != "" {
		t.Fatalf("expected ProjectID inside review worktree to be empty, got %q", got)
	}
}
