package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func newLifecycleTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	logDir := t.TempDir()
	output := security.NewOutputProcessor(logDir, 32768, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       60 * time.Second,
		MaxBGTasks:         4,
	})
	return mgr, repoDir
}

func TestLaunchBGTaskPreStartCancellationAndShutdownGate(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)

	prepareEntered := make(chan struct{})
	allowPrepareReturn := make(chan struct{})
	var cleanupCalls atomic.Int32
	var onCompleteCalls atomic.Int32
	var completeStatus atomic.Value

	launchErrCh := make(chan error, 1)
	go func() {
		_, err := mgr.launchBGTask(bgLaunchSpec{
			IDPrefix:     "bg",
			Kind:         BGTaskKindExternal,
			Project:      "github.com/org/repo",
			RepoRoot:     repoDir,
			WorkDir:      repoDir,
			CommandLabel: "prestart-cancel-test",
			Prepare: func(ctx context.Context, _, _ string) (*bgPreparedCmd, error) {
				close(prepareEntered)
				<-allowPrepareReturn
				cmd := exec.CommandContext(ctx, "sleep", "30")
				return &bgPreparedCmd{
					Cmd: cmd,
					CleanupPreStart: func() {
						cleanupCalls.Add(1)
					},
					OnComplete: func(status BGStatus) {
						onCompleteCalls.Add(1)
						completeStatus.Store(status)
					},
				}, nil
			},
		})
		launchErrCh <- err
	}()

	<-prepareEntered

	// Seal and cancel active runs while Prepare is in flight.
	mgr.BeginShutdown()
	mgr.CancelActiveRuns()

	drainDone := make(chan bool, 1)
	go func() {
		drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		drainDone <- mgr.Drain(drainCtx)
	}()

	close(allowPrepareReturn)

	err := <-launchErrCh
	if err == nil {
		t.Fatal("expected launchBGTask to fail closed after shutdown started during Prepare")
	}
	if drained := <-drainDone; !drained {
		t.Fatal("expected Drain to return true once pending Prepare reservation unwound")
	}
	if got := cleanupCalls.Load(); got != 1 {
		t.Fatalf("expected CleanupPreStart to run exactly once, got %d", got)
	}
	if got := onCompleteCalls.Load(); got != 1 {
		t.Fatalf("expected OnComplete to run exactly once, got %d", got)
	}
	if got, _ := completeStatus.Load().(BGStatus); got != BGStatusKilled {
		t.Fatalf("expected OnComplete status %q, got %q", BGStatusKilled, got)
	}
}

func TestDrainReportsFalseWhenOnCompleteOverrunsContext(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)

	onCompleteStarted := make(chan struct{})
	releaseOnComplete := make(chan struct{})
	var releaseOnce atomic.Bool
	release := func() {
		if releaseOnce.CompareAndSwap(false, true) {
			close(releaseOnComplete)
		}
	}
	defer release()

	_, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "oncomplete-overrun-test",
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "sleep", "30"), nil, nil
		},
		OnComplete: func(_ BGStatus) {
			close(onCompleteStarted)
			<-releaseOnComplete
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG failed: %v", err)
	}

	shortCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if mgr.Drain(shortCtx) {
		t.Fatal("expected Drain to return false when OnComplete exceeds drain context")
	}
	<-onCompleteStarted

	// Once OnComplete unblocks, a subsequent Drain must report true cleanly.
	release()
	fullCtx, fullCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer fullCancel()
	if !mgr.Drain(fullCtx) {
		t.Fatal("expected subsequent Drain to return true after OnComplete finished")
	}
}

func TestKillRequestedStateBeforeSignalOrdering(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)

	var finalStatus atomic.Value
	doneCh := make(chan struct{})
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "bg",
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "kill-ordering-test",
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "sleep", "30"), nil, nil
		},
		OnComplete: func(status BGStatus) {
			finalStatus.Store(status)
			close(doneCh)
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG failed: %v", err)
	}

	// CancelActiveRuns must set bt.killRequested before canceling shutdownCtx.
	mgr.CancelActiveRuns()

	drainCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !mgr.Drain(drainCtx) {
		t.Fatal("expected Drain to complete cleanly")
	}
	<-doneCh

	if got, _ := finalStatus.Load().(BGStatus); got != BGStatusKilled {
		t.Fatalf("expected shutdown-terminated task status %q, got %q", BGStatusKilled, got)
	}
	poll, err := mgr.PollBG(info.ID, 0, 1024)
	if err != nil {
		t.Fatalf("PollBG failed: %v", err)
	}
	if poll.Task.Status != BGStatusKilled {
		t.Fatalf("expected persisted task status %q, got %q", BGStatusKilled, poll.Task.Status)
	}
}

func TestManagerShutdownDoesNotCloseExternallyInjectedCredentials(t *testing.T) {
	t.Setenv("TEST_SUPERVISOR_GH_TOKEN", "ghp_supervisor_ownership_test_123456")
	creds, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{
			TokenEnv: "TEST_SUPERVISOR_GH_TOKEN",
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials failed: %v", err)
	}
	defer creds.Close()

	mgr, _ := newLifecycleTestManager(t)
	mgr.SetCredentials(creds)

	// Manager.Shutdown and Manager.Drain must never close externally injected ControlCredentials.
	mgr.Shutdown()
	if creds.runtimeDir == "" {
		t.Fatalf("expected ControlCredentials to create a runtimeDir")
	}
	if _, statErr := os.Stat(creds.runtimeDir); statErr != nil {
		t.Fatalf("expected externally owned ControlCredentials runtimeDir to remain intact after Manager.Shutdown, got %v", statErr)
	}

	// Owner explicitly closes ControlCredentials.
	creds.Close()
	if _, statErr := os.Stat(creds.runtimeDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected ControlCredentials runtimeDir to be removed after owner Close(), got %v", statErr)
	}
}

func TestStartExternalBGUsesManagerDefaultBGTimeout(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		DefaultBGTimeout:   150 * time.Millisecond,
		MaxBGTimeout:       5 * time.Second,
		MaxBGTasks:         4,
	})
	defer mgr.Shutdown()

	doneCh := make(chan BGStatus, 1)
	_, err = mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "ext",
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "default-timeout-test",
		// Timeout omitted (0) must inherit Limits.DefaultBGTimeout instead of hardcoded 30m.
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "sleep", "10"), nil, nil
		},
		OnComplete: func(status BGStatus) {
			doneCh <- status
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG failed: %v", err)
	}

	select {
	case status := <-doneCh:
		if status != BGStatusTimedOut {
			t.Fatalf("expected status %q, got %q", BGStatusTimedOut, status)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for StartExternalBG to inherit Limits.DefaultBGTimeout")
	}
}

func TestLaunchBGTaskPreStartDeadlineExceededReportsTimedOutAndCleanupOrder(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	var (
		mu     sync.Mutex
		events []string
		status BGStatus
	)
	record := func(e string) {
		mu.Lock()
		events = append(events, e)
		mu.Unlock()
	}

	_, err := mgr.launchBGTask(bgLaunchSpec{
		IDPrefix:     "bg",
		Kind:         BGTaskKindExternal,
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "prestart-deadline-test",
		Timeout:      60 * time.Millisecond,
		Prepare: func(ctx context.Context, _, _ string) (*bgPreparedCmd, error) {
			<-ctx.Done()
			return &bgPreparedCmd{
				Cmd: exec.CommandContext(ctx, "sleep", "5"),
				CleanupPreStart: func() {
					record("cleanup_pre_start")
				},
				OnComplete: func(s BGStatus) {
					mu.Lock()
					status = s
					events = append(events, "on_complete")
					mu.Unlock()
				},
			}, nil
		},
	})
	if err == nil {
		t.Fatal("expected launchBGTask to fail when taskCtx deadline expires during Prepare")
	}
	if status != BGStatusTimedOut {
		t.Fatalf("expected pre-Start DeadlineExceeded status %q, got %q", BGStatusTimedOut, status)
	}
	wantEvents := []string{"cleanup_pre_start", "on_complete"}
	if !reflect.DeepEqual(events, wantEvents) {
		t.Fatalf("expected CleanupPreStart before OnComplete (%v), got %v", wantEvents, events)
	}
}

func TestLaunchBGTaskCleanupPreStartRunsBeforeOnCompleteOnStartFailure(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	var events []string
	_, err := mgr.launchBGTask(bgLaunchSpec{
		IDPrefix:     "dc",
		Kind:         BGTaskKindDevContainer,
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "start-failure-cleanup-order",
		Prepare: func(ctx context.Context, _, _ string) (*bgPreparedCmd, error) {
			return &bgPreparedCmd{
				Cmd: exec.CommandContext(ctx, filepath.Join(repoDir, "nonexistent-binary-for-test")),
				CleanupPreStart: func() {
					events = append(events, "cleanup_pre_start")
				},
				OnComplete: func(_ BGStatus) {
					events = append(events, "on_complete")
				},
			}, nil
		},
	})
	if err == nil {
		t.Fatal("expected launchBGTask to fail on nonexistent binary")
	}
	want := []string{"cleanup_pre_start", "on_complete"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("expected CleanupPreStart before OnComplete (%v), got %v", want, events)
	}
}

func TestDrainHonorsExpiredContextWithoutBlockingOnNotifyWG(t *testing.T) {
	mgr, _ := newLifecycleTestManager(t)
	mgr.notifyWG.Add(1)
	defer mgr.notifyWG.Done()

	expiredCtx, cancel := context.WithCancel(context.Background())
	cancel()

	start := time.Now()
	_ = mgr.Drain(expiredCtx)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("expected Drain with already-expired context to skip 3s notifyWG wait, took %v", elapsed)
	}
}

func TestLaunchBGTaskCleanupPreStartRunsBeforeOnCompleteOnSuccess(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	var (
		mu     sync.Mutex
		events []string
		status BGStatus
	)
	doneCh := make(chan struct{})

	_, err := mgr.launchBGTask(bgLaunchSpec{
		IDPrefix:     "dc",
		Kind:         BGTaskKindDevContainer,
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "success-cleanup-order",
		Prepare: func(ctx context.Context, _, _ string) (*bgPreparedCmd, error) {
			return &bgPreparedCmd{
				Cmd: exec.CommandContext(ctx, "sh", "-c", "true"),
				CleanupPreStart: func() {
					mu.Lock()
					events = append(events, "cleanup_pre_start")
					mu.Unlock()
				},
				OnComplete: func(s BGStatus) {
					mu.Lock()
					status = s
					events = append(events, "on_complete")
					mu.Unlock()
					close(doneCh)
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("launchBGTask failed: %v", err)
	}
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for success-path OnComplete")
	}
	if status != BGStatusCompleted {
		t.Fatalf("expected status %q, got %q", BGStatusCompleted, status)
	}
	want := []string{"cleanup_pre_start", "on_complete"}
	if !reflect.DeepEqual(events, want) {
		t.Fatalf("expected CleanupPreStart before OnComplete (%v), got %v", want, events)
	}
}
