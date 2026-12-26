package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type round24CFStubMiddleware struct {
	acceptCookie string
}

func (s *round24CFStubMiddleware) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, err := r.Cookie("CF_Authorization"); err == nil && c.Value == s.acceptCookie {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

func TestTasksUI_BothModeBuiltinOAuthAcceptsCloudflareAccessCookie(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Server.TasksUIEnabled = true
	deps.Config.Server.TasksPath = "/tasks"
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "both"
	deps.Config.Auth.CloudflareAccess.TeamDomain = "https://example.cloudflareaccess.com"
	deps.Config.Auth.CloudflareAccess.Audience = "aud-test"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:  "builtin",
		PublicURL: "https://mcp.example.com",
		Builtin: config.BuiltinOAuthConfig{
			ClientID:            "default-client",
			AdminPasswordEnv:    "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
		},
	}

	builtinOAuth, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "default-client",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	deps.OAuthServer = builtinOAuth
	deps.Auth = &round24CFStubMiddleware{acceptCookie: "valid-cf-jwt"}

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. Valid CF_Authorization cookie accesses /tasks/api without builtin dashboard session cookie.
	reqAPI := httptest.NewRequest(http.MethodGet, "/tasks/api", nil)
	reqAPI.Host = "mcp.example.com"
	reqAPI.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "valid-cf-jwt"})
	recAPI := httptest.NewRecorder()
	handler.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusOK {
		t.Fatalf("expected 200 on /tasks/api with valid CF_Authorization in auth.mode=both, got %d body=%s", recAPI.Code, recAPI.Body.String())
	}

	// 2. Valid CF_Authorization cookie accesses HTML /tasks directly without redirecting to /tasks/login.
	reqHTML := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	reqHTML.Host = "mcp.example.com"
	reqHTML.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "valid-cf-jwt"})
	recHTML := httptest.NewRecorder()
	handler.ServeHTTP(recHTML, reqHTML)
	if recHTML.Code != http.StatusOK {
		t.Fatalf("expected 200 on /tasks HTML with valid CF_Authorization in auth.mode=both, got %d", recHTML.Code)
	}

	// 3. Invalid CF_Authorization cookie on HTML /tasks falls back to /tasks/login redirect.
	reqBadHTML := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	reqBadHTML.Host = "mcp.example.com"
	reqBadHTML.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "expired-cf-jwt"})
	recBadHTML := httptest.NewRecorder()
	handler.ServeHTTP(recBadHTML, reqBadHTML)
	if recBadHTML.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect to /tasks/login for invalid CF_Authorization on /tasks, got %d", recBadHTML.Code)
	}

	// 4. POST /tasks/api/bg-1/kill with valid CF_Authorization cookie and NO X-Requested-With still enforces CSRF (403).
	reqKill := httptest.NewRequest(http.MethodPost, "/tasks/api/bg-1/kill", nil)
	reqKill.Host = "mcp.example.com"
	reqKill.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "valid-cf-jwt"})
	recKill := httptest.NewRecorder()
	handler.ServeHTTP(recKill, reqKill)
	if recKill.Code != http.StatusForbidden {
		t.Fatalf("expected 403 CSRF rejection for CF_Authorization cookie kill without X-Requested-With, got %d", recKill.Code)
	}
}
