package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestTasksUIKill_EnforcesCSRFHeaderOutsideBuiltinLogin_R17(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, task.Limits{})

	cfg := config.Default()
	cfg.Server.TasksUIEnabled = true
	cfg.Auth.LocalDevBypass = true // useBuiltinLogin == false (same CSRF branch as Cloudflare cookie auth)

	mux := http.NewServeMux()
	registerTasksUIRoutes(mux, Dependencies{
		Config: cfg,
		Tasks:  mgr,
	}, newTestAuthorizer(t, cfg, nil))

	// 1. POST /kill without X-Requested-With and without Bearer token must be rejected (403).
	reqNoHeader := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/api/bg-123/kill", nil)
	recNoHeader := httptest.NewRecorder()
	mux.ServeHTTP(recNoHeader, reqNoHeader)
	if recNoHeader.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when X-Requested-With is missing on non-Bearer kill POST, got %d: %s", recNoHeader.Code, recNoHeader.Body.String())
	}

	// 2. POST /kill WITH X-Requested-With passes the CSRF check (and reaches task lookup -> 404).
	reqWithHeader := httptest.NewRequest(http.MethodPost, "http://localhost/tasks/api/bg-123/kill", nil)
	reqWithHeader.Header.Set("X-Requested-With", "workspace-mcp-ui")
	recWithHeader := httptest.NewRecorder()
	mux.ServeHTTP(recWithHeader, reqWithHeader)
	if recWithHeader.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after passing CSRF check with X-Requested-With, got %d: %s", recWithHeader.Code, recWithHeader.Body.String())
	}
}
