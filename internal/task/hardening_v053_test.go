package task

import (
	"context"
	"os"
	"os/exec"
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

func TestScopedDispatchExternalBGIntegrationAndRunningBGRejection(t *testing.T) {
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

	// 1. Running background task on repoRoot MUST block BeginScopedDispatch.
	bgRun, err := mgr.StartBG("github.com/acme/demo", "github.com/acme/demo", "sleep 2", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	if _, err := mgr.BeginScopedDispatch(repoRoot); err == nil || !strings.Contains(err.Error(), "background tasks") {
		_, _ = mgr.KillBG(bgRun.ID)
		t.Fatalf("expected BeginScopedDispatch to reject while BG task is running, got: %v", err)
	}
	_, _ = mgr.KillBG(bgRun.ID)
	_, _ = mgr.WaitBG(context.Background(), bgRun.ID, 0, 1024, 5*time.Second)

	// 2. Role-scoped dispatch acquiring BeginScopedDispatch BEFORE StartExternalBG
	// with AllowDuringScopedDispatch=true MUST NOT self-reject, while a concurrent
	// non-scoped ExternalBG (e.g. review_code) MUST be rejected.
	release, err := mgr.BeginScopedDispatch(repoRoot)
	if err != nil {
		t.Fatalf("BeginScopedDispatch after BG finished: %v", err)
	}
	doneCh := make(chan struct{})
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:                  "sub",
		Project:                   "github.com/acme/demo",
		RepoRoot:                  repoRoot,
		WorkDir:                   repoRoot,
		CommandLabel:              "scoped-dispatch-test",
		Timeout:                   10 * time.Second,
		AllowDuringScopedDispatch: true,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(taskCtx, "/bin/sh", "-c", "sleep 0.3 && echo scoped-ok")
			cmd.Dir = repoRoot
			return cmd, nil, nil
		},
		OnComplete: func(_ BGStatus) {
			release()
			close(doneCh)
		},
	})
	if err != nil {
		release()
		t.Fatalf("expected StartExternalBG with AllowDuringScopedDispatch=true to succeed, got: %v", err)
	}

	// Concurrent external BG (e.g. review_code) MUST be blocked while scoped dispatch is active.
	if _, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/acme/demo",
		RepoRoot:     repoRoot,
		WorkDir:      repoRoot,
		CommandLabel: "concurrent-review-test",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(taskCtx, "/bin/sh", "-c", "echo should-not-run")
			cmd.Dir = repoRoot
			return cmd, nil, nil
		},
	}); err == nil || !strings.Contains(err.Error(), "role-scoped") {
		t.Fatalf("expected concurrent StartExternalBG without AllowDuringScopedDispatch to be rejected, got: %v", err)
	}

	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil || !strings.Contains(res.Output, "scoped-ok") {
		t.Fatalf("expected scoped ExternalBG to complete with output, got res=%+v err=%v", res, err)
	}
	<-doneCh
}
