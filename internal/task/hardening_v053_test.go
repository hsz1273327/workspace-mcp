package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestBeginScopedDispatchBlocksConcurrentMutations(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

	// Bridge execution MUST fail closed when resolved executor is direct (not devcontainer).
	if _, err := mgr.runBashFromBridge(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo bridge-ok", 5*time.Second, ""); err == nil || !strings.Contains(err.Error(), "fail-closed") {
		t.Fatalf("expected runBashFromBridge to fail closed on direct router, got err=%v", err)
	}
	// Internal allowDuringScopedDispatch path still permits exempted sync execution while scoped dispatch is active.
	res, err := mgr.runSyncWithOptions(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "bash", []string{"-c", "echo bridge-ok"}, 5*time.Second, false, true, false, "")
	if err != nil || !strings.Contains(res.Output, "bridge-ok") {
		t.Fatalf("expected allowDuringScopedDispatch sync exec to succeed during scoped dispatch, got res=%+v err=%v", res, err)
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
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

func TestBeginRepoWriteActivityAndScopedDispatchMutualExclusion(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

	// 1. Active scoped dispatch must be visible in ActiveRepoRoots and block
	// reserveSyncSlot, reserveDevContainerLifecycleBGSlot, and BeginRepoWriteActivity.
	releaseScoped, err := mgr.BeginScopedDispatch(repoRoot)
	if err != nil {
		t.Fatalf("BeginScopedDispatch: %v", err)
	}
	if _, ok := mgr.ActiveRepoRoots()[repoRoot]; !ok {
		t.Fatal("expected ActiveRepoRoots to include repoRoot during scoped dispatch")
	}
	if _, busy, err := mgr.reserveSyncSlot(repoRoot); err != nil || !busy {
		t.Fatalf("expected reserveSyncSlot to report busy=true during scoped dispatch, got busy=%v err=%v", busy, err)
	}
	if _, _, _, err := mgr.reserveDevContainerLifecycleBGSlot(repoRoot, "github.com/acme/demo", "rebuild"); err == nil {
		t.Fatal("expected reserveDevContainerLifecycleBGSlot to reject during scoped dispatch")
	}
	if _, err := mgr.BeginRepoWriteActivity("github.com/acme/demo"); err == nil || !strings.Contains(err.Error(), "role-scoped") {
		t.Fatalf("expected BeginRepoWriteActivity to reject during scoped dispatch, got: %v", err)
	}
	releaseScoped()

	// 2. Active repo write activity (e.g. apply_patch) must block BeginScopedDispatch
	// and reserveSyncSlot until released.
	releaseWrite, err := mgr.BeginRepoWriteActivity("github.com/acme/demo")
	if err != nil {
		t.Fatalf("BeginRepoWriteActivity after release: %v", err)
	}
	if _, ok := mgr.ActiveRepoRoots()[repoRoot]; !ok {
		t.Fatal("expected ActiveRepoRoots to include repoRoot during BeginRepoWriteActivity")
	}
	if _, err := mgr.BeginScopedDispatch(repoRoot); err == nil {
		t.Fatal("expected BeginScopedDispatch to reject while BeginRepoWriteActivity is active")
	}
	if _, busy, err := mgr.reserveSyncSlot(repoRoot); err != nil || !busy {
		t.Fatalf("expected reserveSyncSlot to report busy=true during BeginRepoWriteActivity, got busy=%v err=%v", busy, err)
	}
	releaseWrite()

	releaseScoped2, err := mgr.BeginScopedDispatch(repoRoot)
	if err != nil {
		t.Fatalf("expected BeginScopedDispatch to succeed after BeginRepoWriteActivity released, got: %v", err)
	}
	releaseScoped2()
}

func TestAcquireImplicitLifecycleExemptsOwningExternalBGTask(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

	var capturedTaskID string
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      "github.com/acme/demo",
		RepoRoot:     repoRoot,
		WorkDir:      repoRoot,
		CommandLabel: "bridge-owner-test",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			capturedTaskID = ExternalBGTaskIDFromContext(taskCtx)
			cmd := exec.CommandContext(taskCtx, "/bin/sh", "-c", "sleep 2")
			cmd.Dir = repoRoot
			return cmd, nil, nil
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}
	defer func() {
		_, _ = mgr.KillBG(info.ID)
		_, _ = mgr.WaitBG(context.Background(), info.ID, 0, 1024, 5*time.Second)
	}()
	if capturedTaskID == "" || capturedTaskID != info.ID {
		t.Fatalf("expected ExternalBGTaskIDFromContext=%q, got %q", info.ID, capturedTaskID)
	}

	// Without exemption, acquireImplicitLifecycle MUST reject the running BG task.
	if _, err := mgr.acquireImplicitLifecycle(repoRoot, 1, 0, ""); err == nil || !strings.Contains(err.Error(), "background tasks") {
		t.Fatalf("expected acquireImplicitLifecycle without exemption to reject, got: %v", err)
	}

	// Exempting the owning ExternalBG task MUST succeed.
	release, err := mgr.acquireImplicitLifecycle(repoRoot, 1, 0, capturedTaskID)
	if err != nil {
		t.Fatalf("expected acquireImplicitLifecycle exempting owner %q to succeed, got: %v", capturedTaskID, err)
	}
	release()

	// Adding a second unrelated running BG task MUST still block even with owner exempted.
	other, err := mgr.StartBG("github.com/acme/demo", "github.com/acme/demo", "sleep 2", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG other: %v", err)
	}
	defer func() {
		_, _ = mgr.KillBG(other.ID)
		_, _ = mgr.WaitBG(context.Background(), other.ID, 0, 1024, 5*time.Second)
	}()
	if _, err := mgr.acquireImplicitLifecycle(repoRoot, 1, 0, capturedTaskID); err == nil || !strings.Contains(err.Error(), "background tasks") {
		t.Fatalf("expected acquireImplicitLifecycle to reject unrelated BG task, got: %v", err)
	}
}

func TestWatchBGTaskCleansUpDevContainerExecOnNormalExit(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

	var mu sync.Mutex
	var cleaned []string
	mgr.cleanupExecHook = func(gotRepo, gotExecID string) {
		mu.Lock()
		cleaned = append(cleaned, gotRepo+":"+gotExecID)
		mu.Unlock()
	}

	taskCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	cmd := exec.CommandContext(taskCtx, "/bin/sh", "-c", "exit 0")
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("cmd.Start: %v", err)
	}
	bt := &bgTask{
		info: BGTaskInfo{
			ID:          "bg-dc-normal",
			Status:      BGStatusRunning,
			RuntimeMode: runtime.ModeDevContainer,
		},
		repoRoot: repoRoot,
		execID:   "exec-normal-1",
		cmd:      cmd,
		cancel:   cancel,
		buf:      newLockedBuffer(1024, nil),
		doneCh:   make(chan struct{}),
	}
	mgr.watchBGTask(taskCtx, bt)

	mu.Lock()
	defer mu.Unlock()
	want := repoRoot + ":exec-normal-1"
	if len(cleaned) != 1 || cleaned[0] != want {
		t.Fatalf("expected watchBGTask to clean up DevContainer exec once on normal exit (%q), got: %v", want, cleaned)
	}
}

func TestAcquireImplicitLifecycleExemptsPendingOwnBGTask(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

	// Reserve an uncommitted BG slot for "sub-pending-1" (simulating the window between
	// cmd.Start() and commitBG() while the bridge is already accepting requests).
	commit, abort, err := mgr.reserveBGSlotWithID("sub-pending-1", repoRoot, nil)
	if err != nil {
		t.Fatalf("reserveBGSlotWithID: %v", err)
	}
	_ = commit
	defer abort()

	release, err := mgr.acquireImplicitLifecycle(repoRoot, 1, 0, "sub-pending-1")
	if err != nil {
		t.Fatalf("expected acquireImplicitLifecycle to exempt owning pending BG task, got: %v", err)
	}
	release()

	if _, err := mgr.acquireImplicitLifecycle(repoRoot, 1, 0, "sub-other"); err == nil || !strings.Contains(err.Error(), "other commands are active") {
		t.Fatalf("expected acquireImplicitLifecycle to reject unrelated pending BG task, got: %v", err)
	}
}

func TestConcurrentScopedDispatchWriteActivitySyncAndExternalBGRace(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, nil, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         8,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	t.Cleanup(mgr.Shutdown)

	const workers = 4
	const iters = 15
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(4)
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if rel, err := mgr.BeginScopedDispatch(repoRoot); err == nil {
					rel()
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if rel, err := mgr.BeginRepoWriteActivity("github.com/acme/demo"); err == nil {
					rel()
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if rel, busy, err := mgr.reserveSyncSlot(repoRoot); err == nil && !busy && rel != nil {
					rel()
				}
			}
		}()
		go func() {
			defer wg.Done()
			for i := 0; i < iters; i++ {
				if commit, abort, err := mgr.reserveBGSlotWithID("", repoRoot, nil); err == nil {
					_ = commit
					abort()
				}
			}
		}()
	}
	wg.Wait()

	mgr.mu.Lock()
	defer mgr.mu.Unlock()
	if len(mgr.activeScopedDispatch) != 0 || len(mgr.activeSync) != 0 || len(mgr.activeLifecycle) != 0 || len(mgr.pendingBGRoots) != 0 || len(mgr.pendingBGTaskRoots) != 0 {
		t.Fatalf("expected all coordination maps empty after concurrent race, got scoped=%v sync=%v lifecycle=%v pending=%v pendingIDs=%v", mgr.activeScopedDispatch, mgr.activeSync, mgr.activeLifecycle, mgr.pendingBGRoots, mgr.pendingBGTaskRoots)
	}
}

func TestRunSyncWithOptionsSkipsStartWhenContextAlreadyCanceled(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/demo"}))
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

	t.Run("already_canceled_direct_path", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err = mgr.runSyncWithOptions(ctx, "github.com/acme/demo", "github.com/acme/demo", "bash", []string{"-c", "echo ran > " + marker}, 5*time.Second, false, false, false, "")
		//Why: Assert exact context.Canceled (not wrapped "start command: ...") so the test
		// fails if the pre-Start execCtx.Err() guard is removed.
		if err != context.Canceled {
			t.Fatalf("expected context.Canceled from pre-Start guard, got %v", err)
		}
		if _, statErr := os.Stat(marker); statErr == nil {
			t.Fatalf("command must not start when context is already canceled")
		}
	})

	t.Run("contextless_cmd_canceled_before_start", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "started")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		mgr.prepareSyncCmdHook = func(_ *exec.Cmd) *exec.Cmd {
			// Simulate DevContainerExecutor.PrepareCommand returning a context-less exec.Command
			// and ctx canceling between PrepareCommand and Start().
			cancel()
			return exec.Command("bash", "-c", "echo ran > "+marker)
		}
		t.Cleanup(func() { mgr.prepareSyncCmdHook = nil })

		_, err = mgr.runSyncWithOptions(ctx, "github.com/acme/demo", "github.com/acme/demo", "bash", []string{"-c", "echo ran > " + marker}, 5*time.Second, false, false, false, "")
		if err != context.Canceled {
			t.Fatalf("expected context.Canceled for context-less cmd canceled before Start, got %v", err)
		}
		if _, statErr := os.Stat(marker); statErr == nil {
			t.Fatalf("context-less command must not start when context is already canceled")
		}
	})
}
