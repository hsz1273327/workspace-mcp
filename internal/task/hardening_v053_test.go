package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestBeginScopedDispatchBlocksConcurrentMutations(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, []string{"github.com/acme/demo"})
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, nil, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})

	release, err := mgr.BeginScopedDispatch(repoRoot)
	if err != nil {
		t.Fatalf("BeginScopedDispatch: %v", err)
	}
	defer release()

	if !mgr.IsScopedDispatchActiveForPath("github.com/acme/demo") {
		t.Fatal("expected IsScopedDispatchActiveForPath to return true")
	}
	if _, err := mgr.BeginScopedDispatch(repoRoot); err == nil || !strings.Contains(err.Error(), "already active") {
		t.Fatalf("expected second BeginScopedDispatch to fail, got: %v", err)
	}
	if _, err := mgr.RunBash(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "role-scoped") {
		t.Fatalf("expected RunBash to be blocked during scoped dispatch, got: %v", err)
	}
	if _, err := mgr.StartBG("github.com/acme/demo", "github.com/acme/demo", "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "role-scoped") {
		t.Fatalf("expected StartBG to be blocked during scoped dispatch, got: %v", err)
	}

	// Bridge execution MUST still be permitted while scoped dispatch is active.
	res, err := mgr.runBashFromBridge(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo bridge-ok", 5*time.Second)
	if err != nil || !strings.Contains(res.Output, "bridge-ok") {
		t.Fatalf("expected runBashFromBridge to succeed during scoped dispatch, got res=%+v err=%v", res, err)
	}

	release()
	if mgr.IsScopedDispatchActiveForPath("github.com/acme/demo") {
		t.Fatal("expected IsScopedDispatchActiveForPath to return false after release")
	}
	res2, err := mgr.RunBash(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo after-ok", 5*time.Second)
	if err != nil || !strings.Contains(res2.Output, "after-ok") {
		t.Fatalf("expected RunBash to succeed after release, got res=%+v err=%v", res2, err)
	}
}
