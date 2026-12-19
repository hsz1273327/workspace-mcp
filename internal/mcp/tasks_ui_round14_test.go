package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestTasksUIKill_CookieAuthCannotSkipCSRFWithForgedBearerHeader(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Server.TasksUIEnabled = true
	deps.Config.Server.TasksPath = "/tasks"
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:  "builtin",
		PublicURL: "https://mcp.example.com",
		Builtin: config.BuiltinOAuthConfig{
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"dev-1": {Role: "developer"},
			},
		},
	}

	builtinOAuth, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "dev-1", ClientSecret: "sec-dev"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	deps.Auth = builtinOAuth
	deps.OAuthServer = builtinOAuth

	handler, err := NewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// Issue a valid dashboard session cookie.
	recCookie := httptest.NewRecorder()
	if err := builtinOAuth.IssueDashboardSessionCookie(recCookie, "/tasks", "dev-1", time.Hour); err != nil {
		t.Fatalf("IssueDashboardSessionCookie: %v", err)
	}
	cookies := recCookie.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected dashboard session cookie")
	}

	// POST /tasks/api/bg-1/kill authenticated by cookie with a forged Authorization: bearer header
	// and NO X-Requested-With header MUST still be rejected with 403.
	req := httptest.NewRequest(http.MethodPost, "/tasks/api/bg-1/kill", nil)
	req.Host = "mcp.example.com"
	req.AddCookie(cookies[0])
	req.Header.Set("Authorization", "Bearer forged-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cookie-auth kill without X-Requested-With even with forged Authorization header, got %d body=%s", rec.Code, rec.Body.String())
	}
}
