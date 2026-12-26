package mcp

import (
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestParseOptionalTimeoutSec_MCPPackage(t *testing.T) {
	if d, err := parseOptionalTimeoutSec("timeout_sec", 0); err != nil || d != 0 {
		t.Fatalf("expected 0s, got (%v, %v)", d, err)
	}
	if d, err := parseOptionalTimeoutSec("wait_timeout_sec", 30); err != nil || d != 30*time.Second {
		t.Fatalf("expected 30s, got (%v, %v)", d, err)
	}
	if _, err := parseOptionalTimeoutSec("timeout_sec", -5); err == nil {
		t.Fatalf("expected error for negative timeout_sec")
	}
	if _, err := parseOptionalTimeoutSec("wait_timeout_sec", math.MaxInt); err == nil {
		t.Fatalf("expected error for int64-overflow wait_timeout_sec")
	}
}

func TestTasksLogin_MultiTabPreservesCSRFCookie(t *testing.T) {
	wsRoot := t.TempDir()
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIPrefixes = []string{"https://oauth-redirect.googleusercontent.com/r/"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"dev-client": makeTestClientCfg(testClientPolicy{Role: security.RoleDeveloper}),
	}
	cfg.Workspace.Root = wsRoot
	cfg.Server.TasksUIEnabled = true
	cfg.Server.TasksPath = "/tasks"

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:                  cfg.Auth.OAuth.PublicURL,
		MCPPath:                    cfg.Server.MCPPath,
		AdminPassword:              "super-secret-admin-pass",
		SigningSecret:              []byte("super-secret-signing-key-32-bytes!!"),
		AllowedRedirectURIPrefixes: []string{"https://oauth-redirect.googleusercontent.com/r/"},
		Clients:                    []security.BuiltinOAuthClient{{ClientID: "dev-client"}},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	wsSvc := workspace.NewService(guard)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	taskMgr := task.NewManager(guard, router, outProc, task.Limits{})
	t.Cleanup(taskMgr.Shutdown)

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   wsSvc,
		Tasks:       taskMgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	csrfRe := regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)

	// Tab 1 opens GET /tasks/login.
	rec1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil)
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("tab 1 GET /tasks/login status=%d", rec1.Code)
	}
	m1 := csrfRe.FindStringSubmatch(rec1.Body.String())
	if len(m1) != 2 {
		t.Fatalf("tab 1 missing csrf_token in HTML")
	}
	tab1Token := m1[1]
	var csrfCookie *http.Cookie
	for _, c := range rec1.Result().Cookies() {
		if c.Name == "workspace_mcp_tasks_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatalf("tab 1 did not set workspace_mcp_tasks_csrf cookie")
	}

	// Tab 2 opens GET /tasks/login with the browser's existing CSRF cookie.
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/login", nil)
	req2.AddCookie(csrfCookie)
	handler.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("tab 2 GET /tasks/login status=%d", rec2.Code)
	}
	m2 := csrfRe.FindStringSubmatch(rec2.Body.String())
	if len(m2) != 2 || m2[1] != tab1Token {
		t.Fatalf("expected tab 2 to reuse tab 1 CSRF token %q, got %v", tab1Token, m2)
	}

	// Tab 1 submits POST /tasks/login with its original token and succeeds (303 redirect).
	form := url.Values{
		"client_id":  {"dev-client"},
		"password":   {"super-secret-admin-pass"},
		"csrf_token": {tab1Token},
	}
	recPost := httptest.NewRecorder()
	reqPost := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/login", strings.NewReader(form.Encode()))
	reqPost.Header.Set("Sec-Fetch-Site", "same-origin")
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.AddCookie(csrfCookie)
	handler.ServeHTTP(recPost, reqPost)
	if recPost.Code != http.StatusSeeOther {
		t.Fatalf("expected tab 1 POST /tasks/login to succeed with 303, got %d", recPost.Code)
	}
}
