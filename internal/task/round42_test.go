package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

func TestShutdownWithStatusReportsFalseWhenOnCompleteExceedsDrainWindow(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	onCompleteStarted := make(chan struct{})
	releaseOnComplete := make(chan struct{})
	defer close(releaseOnComplete)

	_, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      proj,
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "slow onComplete drain test",
		RuntimeMode:  runtime.ModeDirect,
		Timeout:      30 * time.Second,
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

	drained := mgr.ShutdownWithStatus()
	select {
	case <-onCompleteStarted:
	default:
		t.Fatal("expected OnComplete to have started during shutdown")
	}
	if drained {
		t.Fatal("expected ShutdownWithStatus to return false while OnComplete is still blocked past the 4s drain window")
	}
}

func TestShutdownCancelsAndWaitsForPendingExternalBGPrepare(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	enteredPrepare := make(chan struct{})
	var prepareFinished atomic.Bool
	errCh := make(chan error, 1)

	go func() {
		_, err := mgr.StartExternalBG(ExternalBGOptions{
			IDPrefix:     "sub",
			Project:      proj,
			RepoRoot:     repoDir,
			WorkDir:      repoDir,
			CommandLabel: "pending prepare cancel test",
			RuntimeMode:  runtime.ModeDirect,
			Timeout:      30 * time.Second,
			Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
				close(enteredPrepare)
				<-ctx.Done()
				time.Sleep(150 * time.Millisecond)
				prepareFinished.Store(true)
				return nil, nil, ctx.Err()
			},
		})
		errCh <- err
	}()

	<-enteredPrepare
	drained := mgr.ShutdownWithStatus()
	if !drained {
		t.Fatal("expected ShutdownWithStatus to drain cleanly once Prepare unwinds on context cancellation")
	}
	if !prepareFinished.Load() {
		t.Fatal("expected ShutdownWithStatus to wait for pending Prepare reservation to finish before returning drained=true")
	}
	if err := <-errCh; err == nil {
		t.Fatal("expected StartExternalBG to fail after shutdown canceled Prepare")
	}
}

func TestCancelActiveRunsCancelsInFlightSyncCommand(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	type bashOutcome struct {
		res *SyncResult
		err error
	}
	done := make(chan bashOutcome, 1)
	go func() {
		res, err := mgr.RunBash(context.Background(), proj, proj, "sleep 30", 30*time.Second)
		done <- bashOutcome{res: res, err: err}
	}()

	// Wait briefly for the synchronous task to register its cancel func.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mgr.mu.Lock()
		n := len(mgr.syncCancels)
		mgr.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mgr.CancelActiveRuns()
	select {
	case out := <-done:
		if out.err == nil && (out.res == nil || out.res.ExitCode == 0) {
			t.Fatalf("expected canceled RunBash to fail or exit non-zero, got res=%+v err=%v", out.res, out.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("expected CancelActiveRuns to cancel in-flight RunBash promptly")
	}
	if _, err := mgr.StartBG(proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected StartBG after CancelActiveRuns to fail with shutting down, got %v", err)
	}
}

func TestForgeWorkflowDryRunEnforcesSingleLineValidation(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	gitInit := exec.Command("git", "init")
	gitInit.Dir = repoDir
	if out, err := gitInit.CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v\n%s", err, out)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		WorkDir:     proj,
		Action:      "create_issue",
		DryRun:      true,
		Title:       "bad\ntitle",
		Background:  "background",
		Scope:       "scope",
		Checkpoints: []WorkflowCheckpointInput{{Kind: "test", Text: "run go test"}},
	})
	if err == nil || !strings.Contains(err.Error(), "title") {
		t.Fatalf("expected create_issue dry_run to reject multiline title, got %v", err)
	}

	_, err = mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		WorkDir:     proj,
		Action:      "create_issue",
		DryRun:      true,
		Title:       "good title",
		Milestone:   "v0.6.0\n--bad",
		Background:  "background",
		Scope:       "scope",
		Checkpoints: []WorkflowCheckpointInput{{Kind: "test", Text: "run go test"}},
	})
	if err == nil || !strings.Contains(err.Error(), "milestone") {
		t.Fatalf("expected create_issue dry_run to reject multiline milestone, got %v", err)
	}

	_, err = mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		WorkDir: proj,
		Action:  "create_release",
		DryRun:  true,
		Tag:     "v0.5.3",
		Title:   "v0.5.3",
		Target:  "main\n--draft",
		ZH: &ReleaseNotesLang{
			BugFixes: []string{"修复退出排空"},
		},
		EN: &ReleaseNotesLang{
			BugFixes: []string{"Fix shutdown drain"},
		},
	})
	if err == nil || !strings.Contains(err.Error(), "target") {
		t.Fatalf("expected create_release dry_run to reject multiline target, got %v", err)
	}
}
