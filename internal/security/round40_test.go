package security

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateRepoGitConfigFailsClosedOnMalformedSectionHeader(t *testing.T) {
	repoDir := t.TempDir()
	gitDir := filepath.Join(repoDir, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"\n\turl = https://github.com/org/repo.git\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	err := ValidateRepoGitConfig(repoDir)
	if err == nil {
		t.Fatal("expected ValidateRepoGitConfig to fail closed on unterminated section header")
	}
	if !strings.Contains(err.Error(), "malformed repository git config") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestEnsureDashboardCSRFCookieWithTTLReusesValidToken(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		AdminPassword: "secret-password-123",
		Clients: []BuiltinOAuthClient{
			{ClientID: "cli-1", ClientSecret: "secret-1", AllowedRedirectURIs: []string{"https://app.example.com/callback"}},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// 1. First tab (no existing cookie) mints a fresh 48-hex-char token.
	req1 := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/tasks", nil)
	rec1 := httptest.NewRecorder()
	tok1, err := srv.EnsureDashboardCSRFCookieWithTTL(rec1, req1, "/tasks", 24*time.Hour)
	if err != nil {
		t.Fatalf("first EnsureDashboardCSRFCookieWithTTL: %v", err)
	}
	if !isValidDashboardCSRFToken(tok1) {
		t.Fatalf("expected 48-hex-char CSRF token, got %q", tok1)
	}

	// 2. Second tab carrying the cookie reuses the same token (so tab 1 logout stays valid)
	//    while refreshing the cookie MaxAge.
	req2 := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/tasks", nil)
	for _, c := range rec1.Result().Cookies() {
		req2.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	tok2, err := srv.EnsureDashboardCSRFCookieWithTTL(rec2, req2, "/tasks", 24*time.Hour)
	if err != nil {
		t.Fatalf("second EnsureDashboardCSRFCookieWithTTL: %v", err)
	}
	if tok2 != tok1 {
		t.Fatalf("expected second tab to reuse CSRF token %q, got %q", tok1, tok2)
	}
	var maxAge int
	for _, c := range rec2.Result().Cookies() {
		if c.Name == dashboardCSRFCookieName {
			maxAge = c.MaxAge
		}
	}
	if maxAge != int((24 * time.Hour).Seconds()) {
		t.Fatalf("expected refreshed MaxAge=86400, got %d", maxAge)
	}

	// 3. Malformed existing cookie is replaced with a fresh valid token.
	req3 := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/tasks", nil)
	req3.AddCookie(&http.Cookie{Name: dashboardCSRFCookieName, Value: "not-a-valid-hex-token"})
	rec3 := httptest.NewRecorder()
	tok3, err := srv.EnsureDashboardCSRFCookieWithTTL(rec3, req3, "/tasks", 24*time.Hour)
	if err != nil {
		t.Fatalf("malformed EnsureDashboardCSRFCookieWithTTL: %v", err)
	}
	if !isValidDashboardCSRFToken(tok3) || tok3 == "not-a-valid-hex-token" {
		t.Fatalf("expected malformed cookie to be replaced, got %q", tok3)
	}
}
