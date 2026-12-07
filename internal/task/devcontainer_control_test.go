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

func TestRunPythonConfinedToControlPlaneOutsideDevContainer(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-py")
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	// Stub python3 in a temporary bin dir on PATH so the routing assertion runs deterministically
	// even in minimal test environments without a system python3 binary.
	stubBinDir := t.TempDir()
	stubPython := filepath.Join(stubBinDir, "python3")
	if err := os.WriteFile(stubPython, []byte("#!/bin/sh\necho \"control-plane-python\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Force DevContainer mode with a nonexistent CLI: RunBash must attempt DevContainer and fail,
	// while RunPython must always run directly on the control plane outside DevContainer.
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, "nonexistent-devcontainer-cli")
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-py"

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil {
		t.Fatal("expected RunBash to route to DevContainer and fail with nonexistent devcontainer CLI")
	}

	res, err := mgr.RunPython(context.Background(), proj, proj, `print("control-plane-python")`, 5*time.Second)
	if err != nil {
		t.Fatalf("expected RunPython to execute on control plane outside DevContainer, got err: %v", err)
	}
	if res.RuntimeMode != runtime.ModeDirect || res.ExitCode != 0 || !strings.Contains(res.Output, "control-plane-python") {
		t.Fatalf("unexpected RunPython result: %+v", res)
	}
}

func TestControlDevContainerValidationAndActiveTaskGuard(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	// Invalid action must be rejected
	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "destroy", 0); err == nil {
		t.Fatal("expected invalid action to be rejected")
	}

	// Status on repo without .devcontainer/devcontainer.json succeeds with has_config=false
	st, err := mgr.ControlDevContainer(context.Background(), proj, proj, "status", 0)
	if err != nil {
		t.Fatalf("ControlDevContainer(status) failed: %v", err)
	}
	if st.HasConfig || st.Running || st.Action != "status" || st.Project != proj {
		t.Fatalf("unexpected status result: %+v", st)
	}

	// Rebuild on repo without .devcontainer/devcontainer.json must fail
	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "rebuild", 0); err == nil {
		t.Fatal("expected rebuild to fail when .devcontainer/devcontainer.json is missing")
	}

	// Start a background task on proj and verify rebuild/stop are blocked while active
	bg, err := mgr.StartBG(proj, proj, "sleep 10", 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG failed: %v", err)
	}
	defer func() { _, _ = mgr.KillBG(bg.ID) }()

	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "stop", 0); err == nil || !strings.Contains(err.Error(), "while synchronous or background tasks are running") {
		t.Fatalf("expected stop to be rejected while background task is active, got: %v", err)
	}
	if _, err := mgr.ControlDevContainer(context.Background(), proj, proj, "rebuild", 0); err == nil || !strings.Contains(err.Error(), "while synchronous or background tasks are running") {
		t.Fatalf("expected rebuild to be rejected while background task is active, got: %v", err)
	}
}

func TestClampTimeoutBoundsDefaultToMax(t *testing.T) {
	if got := clampTimeout(0, 60*time.Second, 30*time.Second); got != 30*time.Second {
		t.Fatalf("expected default timeout to be clamped to max 30s, got %v", got)
	}
	if got := clampTimeout(45*time.Second, 60*time.Second, 30*time.Second); got != 30*time.Second {
		t.Fatalf("expected requested timeout to be clamped to max 30s, got %v", got)
	}
	if got := clampTimeout(10*time.Second, 60*time.Second, 30*time.Second); got != 10*time.Second {
		t.Fatalf("expected requested timeout 10s, got %v", got)
	}
}

func TestWaitBGReturnsResultEvenWhenEvictedFromTasksMap(t *testing.T) {
	mgr, _ := newTestManager(t, 4)
	defer mgr.Shutdown()

	buf := newLockedBuffer(4096, nil)
	_, _ = buf.Write([]byte("evicted-output\n"))
	bt := &bgTask{
		info: BGTaskInfo{
			ID:     "bg-evicted",
			Status: BGStatusRunning,
		},
		buf:    buf,
		doneCh: make(chan struct{}),
	}

	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	type waitResult struct {
		res *PollResult
		err error
	}
	waitCh := make(chan waitResult, 1)
	go func() {
		res, err := mgr.WaitBG(context.Background(), bt.info.ID, 0, 4096, 5*time.Second)
		waitCh <- waitResult{res: res, err: err}
	}()

	// Give WaitBG time to resolve bt from m.tasks and block on bt.doneCh,
	// then simulate pruneFinishedLocked evicting the task right before doneCh closes.
	time.Sleep(50 * time.Millisecond)

	now := time.Now()
	bt.mu.Lock()
	bt.info.Status = BGStatusCompleted
	bt.info.ExitCode = 0
	bt.info.FinishedAt = &now
	bt.mu.Unlock()

	mgr.mu.Lock()
	delete(mgr.tasks, bt.info.ID)
	mgr.mu.Unlock()
	close(bt.doneCh)

	got := <-waitCh
	if got.err != nil {
		t.Fatalf("expected WaitBG to succeed after eviction, got error: %v", got.err)
	}
	if got.res.Task.Status != BGStatusCompleted || !strings.Contains(got.res.Output, "evicted-output") {
		t.Fatalf("unexpected WaitBG result after eviction: %+v", got.res)
	}
}
