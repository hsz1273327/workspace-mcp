package security

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestOutputProcessorFilterEnvStripsDockerAuthConfigByDefaultR19(t *testing.T) {
	p := NewOutputProcessor("", 1024, nil)
	filtered := p.FilterEnv([]string{
		"PATH=/usr/bin",
		"DOCKER_AUTH_CONFIG={\"auths\":{\"ghcr.io\":{\"auth\":\"c2VjcmV0\"}}}",
		"docker_auth_config=lowercase-secret",
		"SAFE_VAR=ok",
	})
	for _, kv := range filtered {
		if strings.HasPrefix(strings.ToUpper(kv), "DOCKER_AUTH_CONFIG=") {
			t.Fatalf("expected DOCKER_AUTH_CONFIG to be stripped by default, got %q", kv)
		}
	}
	if len(filtered) != 2 {
		t.Fatalf("expected 2 remaining env vars, got %v", filtered)
	}
}

func TestPathGuardRejectsDanglingSymlinkOutsideRootR19(t *testing.T) {
	wsRoot := t.TempDir()
	outsideDir := t.TempDir()

	guard, err := NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	// Dangling symlink pointing directly to a non-existent path outside workspace root.
	outsideTarget := filepath.Join(outsideDir, "nonexistent-secret.txt")
	if err := os.Symlink(outsideTarget, filepath.Join(wsRoot, "escape-link")); err != nil {
		t.Fatalf("symlink outside: %v", err)
	}
	if _, err := guard.Resolve("escape-link"); err == nil {
		t.Fatal("expected PathGuard.Resolve to reject dangling symlink pointing outside workspace root")
	}
	if _, err := guard.Resolve("escape-link/nested/file.txt"); err == nil {
		t.Fatal("expected PathGuard.Resolve to reject missing suffix beneath dangling outside symlink")
	}

	// Symlink loop must fail cleanly rather than looping forever.
	loopA := filepath.Join(wsRoot, "loop-a")
	loopB := filepath.Join(wsRoot, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatalf("symlink loopA: %v", err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatalf("symlink loopB: %v", err)
	}
	if _, err := guard.Resolve("loop-a"); err == nil {
		t.Fatal("expected PathGuard.Resolve to reject symlink loop")
	}

	// Dangling symlink pointing inside workspace root must still be allowed.
	insideTarget := filepath.Join(wsRoot, "future-dir", "future.txt")
	if err := os.Symlink(insideTarget, filepath.Join(wsRoot, "inside-dangling")); err != nil {
		t.Fatalf("symlink inside: %v", err)
	}
	resolved, err := guard.Resolve("inside-dangling")
	if err != nil {
		t.Fatalf("expected inside dangling symlink to resolve, got error: %v", err)
	}
	if !strings.HasSuffix(resolved, filepath.Join("future-dir", "future.txt")) {
		t.Fatalf("unexpected resolved path for inside dangling symlink: %q", resolved)
	}
}

func TestAuthVerifiersRejectHTTPRedirectsR19(t *testing.T) {
	targetHits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[]}`))
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	cfVerifier, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain: redirector.URL,
		Audience:   "test-aud",
		HTTPClient: redirector.Client(),
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	if _, err := fetchJWKSKeys(context.Background(), cfVerifier.client, redirector.URL+"/cdn-cgi/access/certs"); err == nil {
		t.Fatal("expected CFJWTVerifier client to reject HTTP redirect")
	}

	oauthVerifier, err := NewOAuthVerifier(OAuthOptions{
		PublicURL:     "https://mcp.example.com",
		Issuer:        redirector.URL,
		Audience:      "test-aud",
		AllowedEmails: []string{"dev@example.com"},
		HTTPClient:    redirector.Client(),
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}
	if err := oauthVerifier.discoverOIDCMetadata(context.Background()); err == nil {
		t.Fatal("expected OAuthVerifier OIDC discovery to reject HTTP redirect")
	}
	if targetHits != 0 {
		t.Fatalf("expected redirect target never to be contacted, got %d hits", targetHits)
	}
}
