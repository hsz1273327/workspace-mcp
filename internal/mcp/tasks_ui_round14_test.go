package mcp

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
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
			AdminPasswordEnv:    "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"dev-1": makeTestClientCfg(testClientPolicy{Role: "developer"}),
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

	handler, err := mustNewTestHTTPHandler(t, deps)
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

	// POST /tasks/api/bg-1/kill with a forged Authorization: Bearer header and valid cookie
	// MUST fail with 401 immediately (Branch 2: invalid Authorization never falls back to cookie).
	req := httptest.NewRequest(http.MethodPost, "/tasks/api/bg-1/kill", nil)
	req.Host = "mcp.example.com"
	req.AddCookie(cookies[0])
	req.Header.Set("Authorization", "Bearer forged-token")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for forged Authorization header even with valid session cookie, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTasksUITail_DistinguishesNotFoundFromInternalError(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Server.TasksUIEnabled = true
	deps.Config.Server.TasksPath = "/tasks"
	deps.Config.Auth.LocalDevBypass = true

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	origTail := tailBGAuthorizedFn
	t.Cleanup(func() { tailBGAuthorizedFn = origTail })

	// 1. Missing task maps to 404.
	tailBGAuthorizedFn = func(*task.Manager, string, int, func(task.BGTaskInfo) error) (*task.PollResult, error) {
		return nil, fmt.Errorf("%w: %q", task.ErrTaskNotFound, "bg-missing")
	}
	req := httptest.NewRequest(http.MethodGet, "/tasks/api/bg-missing", nil)
	req.Host = "mcp.example.com"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for ErrTaskNotFound, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 2. Unexpected internal error maps to 500 with generic message, not 404.
	tailBGAuthorizedFn = func(*task.Manager, string, int, func(task.BGTaskInfo) error) (*task.PollResult, error) {
		return nil, errors.New("unexpected backend read failure")
	}
	req = httptest.NewRequest(http.MethodGet, "/tasks/api/bg-1", nil)
	req.Host = "mcp.example.com"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 for unexpected tail error, got %d (%s)", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); body == "" || body == `{"error":"task not found"}` {
		t.Fatalf("unexpected 500 body: %q", body)
	}
}
