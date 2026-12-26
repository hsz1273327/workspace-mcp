package mcp

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestEmptyAllowedHostsEnforcesLoopbackAcrossAllRoutes(t *testing.T) {
	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "devcontainer")
	outputProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	taskMgr := task.NewManager(guard, router, outputProc, task.Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       60 * time.Second,
	})
	defer taskMgr.Shutdown()

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Server.AllowedHosts = nil // Explicitly empty: must restrict all routes to loopback.
	cfg.Server.TasksUIEnabled = true
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://localhost:8080"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example/cb"}

	oauthSrv, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "http://localhost:8080",
		MCPPath:             "/mcp",
		AdminPassword:       "super-secret-r12-admin-pass",
		SigningSecret:       []byte("super-secret-signing-key-32-bytes!!"),
		AllowedRedirectURIs: []string{"https://client.example/cb"},
		StateFile:           filepath.Join(t.TempDir(), "oauth-state.json"),
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "client-a"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	handler, err := mustNewTestHTTPHandler(t, Dependencies{
		Version:     "test-r12",
		Config:      cfg,
		Auth:        oauthSrv,
		OAuthServer: oauthSrv,
		Workspace:   workspace.NewService(guard),
		Tasks:       taskMgr,
	})
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// Non-loopback Host headers must be rejected with 403 on every route when allowed_hosts is empty.
	routes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/tasks"},
		{http.MethodGet, "/tasks/login"},
		{http.MethodGet, "/tasks/api"},
		{http.MethodGet, "/oauth/authorize"},
		{http.MethodPost, "/oauth/token"},
		{http.MethodPost, "/mcp"},
	}
	for _, rt := range routes {
		req := httptest.NewRequest(rt.method, "http://evil.attacker.test"+rt.path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s with Host=evil.attacker.test: got %d, want 403", rt.method, rt.path, rec.Code)
		}
	}

	// Loopback Host headers must still be permitted when allowed_hosts is empty.
	for _, host := range []string{"localhost:8080", "127.0.0.1:8080", "[::1]:8080"} {
		req := httptest.NewRequest(http.MethodGet, "http://"+host+"/healthz", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET /healthz with Host=%s: got %d, want 200", host, rec.Code)
		}
	}

	// Loopback /tasks redirects to /tasks/login (303) rather than 403.
	reqTasks := httptest.NewRequest(http.MethodGet, "http://localhost:8080/tasks", nil)
	recTasks := httptest.NewRecorder()
	handler.ServeHTTP(recTasks, reqTasks)
	if recTasks.Code != http.StatusSeeOther {
		t.Fatalf("GET /tasks with Host=localhost:8080: got %d, want 303", recTasks.Code)
	}
}
