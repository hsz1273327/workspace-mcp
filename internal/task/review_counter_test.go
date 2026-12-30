package task

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func newTestManagerWithReminder(t *testing.T, enabled bool, interval int) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	project := "github.com/acme/demo"
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout:           10 * time.Second,
		MaxSyncTimeout:               30 * time.Second,
		WorkflowGuidanceEnabled:      enabled,
		ReviewLessonReminderInterval: interval,
	})
	t.Cleanup(mgr.Shutdown)
	return mgr, project
}

func TestManagerReviewRoundCounterCadenceIsolationAndReset(t *testing.T) {
	// Disabled guidance or interval=0 never counts or reminds.
	offMgr, proj := newTestManagerWithReminder(t, false, 4)
	if c, rem := offMgr.RecordReviewRound(proj, "feature/a"); c != 0 || rem {
		t.Fatalf("disabled guidance must not record, got c=%d rem=%v", c, rem)
	}
	zeroMgr, _ := newTestManagerWithReminder(t, true, 0)
	if zeroMgr.ReviewLessonReminderInterval() != 0 {
		t.Fatalf("expected interval 0")
	}
	if c, rem := zeroMgr.RecordReviewRound(proj, "feature/a"); c != 0 || rem {
		t.Fatalf("interval=0 must not record, got c=%d rem=%v", c, rem)
	}

	// Interval=4 triggers on 4 and 8, normalizes ref prefixes, and isolates branches/projects.
	mgr, proj := newTestManagerWithReminder(t, true, 4)
	if mgr.ReviewLessonReminderInterval() != 4 {
		t.Fatalf("expected interval 4, got %d", mgr.ReviewLessonReminderInterval())
	}
	refs := []string{"feature/a", "refs/heads/feature/a", "origin/feature/a", "refs/remotes/origin/feature/a"}
	for i := 1; i <= 8; i++ {
		c, rem := mgr.RecordReviewRound(proj, refs[(i-1)%len(refs)])
		wantRem := i%4 == 0
		if c != i || rem != wantRem {
			t.Fatalf("round %d: got (%d, %v), want (%d, %v)", i, c, rem, i, wantRem)
		}
	}

	// Separate branch and separate project have independent counters.
	if c, rem := mgr.RecordReviewRound(proj, "feature/b"); c != 1 || rem {
		t.Fatalf("feature/b round 1: got (%d, %v), want (1, false)", c, rem)
	}
	if c, rem := mgr.RecordReviewRound("github.com/acme/other", "feature/a"); c != 1 || rem {
		t.Fatalf("other project round 1: got (%d, %v), want (1, false)", c, rem)
	}

	// Non-branch refs (empty, HEAD, raw SHA) are ignored.
	for _, bad := range []string{"", "HEAD", "828269d"} {
		if c, rem := mgr.RecordReviewRound(proj, bad); c != 0 || rem {
			t.Fatalf("ref %q should be ignored, got (%d, %v)", bad, c, rem)
		}
	}

	// Explicit reset clears the counter back to 1 on next round.
	mgr.ResetReviewRoundCounter(proj, "feature/a")
	if c, rem := mgr.RecordReviewRound(proj, "feature/a"); c != 1 || rem {
		t.Fatalf("after reset: got (%d, %v), want (1, false)", c, rem)
	}

	// Bounded capacity evicts oldest entry rather than growing unbounded.
	for i := 0; i < maxReviewLessonCounterEntries+5; i++ {
		mgr.RecordReviewRound(proj, fmt.Sprintf("feature/bulk-%04d", i))
	}
	mgr.mu.Lock()
	size := len(mgr.reviewLessonCounters)
	mgr.mu.Unlock()
	if size > maxReviewLessonCounterEntries {
		t.Fatalf("reviewLessonCounters size=%d exceeds cap=%d", size, maxReviewLessonCounterEntries)
	}
}

func TestGitWorkflowBranchDeleteResetsReviewRoundCounter(t *testing.T) {
	mgr, proj := newTestManagerWithReminder(t, true, 2)
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	initGitRepoForGuidanceTest(t, repoDir)
	ctx := context.Background()

	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/temp-reset",
	}); err != nil {
		t.Fatalf("branch_create: %v", err)
	}
	if c, rem := mgr.RecordReviewRound(proj, "feature/temp-reset"); c != 1 || rem {
		t.Fatalf("round 1: got (%d, %v), want (1, false)", c, rem)
	}
	if _, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "master",
	}); err != nil {
		t.Fatalf("switch master: %v", err)
	}
	res, err := mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_delete",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/temp-reset",
	})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("branch_delete failed: err=%v exit=%d out=%q", err, res.ExitCode, res.Output)
	}
	if c, rem := mgr.RecordReviewRound(proj, "feature/temp-reset"); c != 1 || rem {
		t.Fatalf("expected counter reset after branch_delete, got (%d, %v)", c, rem)
	}
}

func TestWorkflowGuidanceFnNotEvaluatedOnFailedStart(t *testing.T) {
	mgr, proj := newTestManagerWithReminder(t, true, 2)
	// 1. Prepare failure must not invoke WorkflowGuidanceFn or advance counter.
	_, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      proj,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: prepare-fail",
		WorkflowGuidanceFn: func() string {
			mgr.RecordReviewRound(proj, "feature/fail-no-count")
			return "should-not-run"
		},
		Prepare: func(context.Context) (*exec.Cmd, func(), error) {
			return nil, nil, errors.New("simulated prepare failure")
		},
	})
	if err == nil {
		t.Fatal("expected StartExternalBG Prepare error")
	}

	// 2. Post-Prepare cmd.Start failure must not invoke WorkflowGuidanceFn either.
	_, err = mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      proj,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: start-fail",
		WorkflowGuidanceFn: func() string {
			mgr.RecordReviewRound(proj, "feature/fail-no-count")
			return "should-not-run"
		},
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, filepath.Join(t.TempDir(), "nonexistent-binary-for-test")), nil, nil
		},
	})
	if err == nil {
		t.Fatal("expected StartExternalBG cmd.Start error")
	}

	// 3. Shutdown rejection on StartExternalBG must not invoke WorkflowGuidanceFn.
	mgr2, proj2 := newTestManagerWithReminder(t, true, 2)
	mgr2.Shutdown()
	_, err = mgr2.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      proj2,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: shutdown-reject",
		WorkflowGuidanceFn: func() string {
			mgr2.RecordReviewRound(proj2, "feature/fail-no-count")
			return "should-not-run"
		},
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "true"), nil, nil
		},
	})
	if err == nil {
		t.Fatal("expected StartExternalBG rejection after shutdown")
	}
	if c, rem := mgr2.RecordReviewRound(proj2, "feature/fail-no-count"); c != 1 || rem {
		t.Fatalf("expected mgr2 counter unaffected by shutdown rejection, got (%d, %v)", c, rem)
	}

	// 4. Shutdown rejection on StartInProcessBG must not invoke WorkflowGuidanceFn.
	mgr3, proj3 := newTestManagerWithReminder(t, true, 2)
	mgr3.Shutdown()
	_, err = mgr3.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      proj3,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: inprocess-shutdown-reject",
		WorkflowGuidanceFn: func() string {
			mgr3.RecordReviewRound(proj3, "feature/fail-no-count")
			return "should-not-run"
		},
		Run: func(context.Context, io.Writer) (int, error) {
			return 0, nil
		},
	})
	if err == nil {
		t.Fatal("expected StartInProcessBG rejection after shutdown")
	}
	if c, rem := mgr3.RecordReviewRound(proj3, "feature/fail-no-count"); c != 1 || rem {
		t.Fatalf("expected mgr3 counter unaffected by in-process shutdown rejection, got (%d, %v)", c, rem)
	}

	// Next genuine round on mgr must still be round 1 (unaffected by Prepare or cmd.Start failures).
	if c, rem := mgr.RecordReviewRound(proj, "feature/fail-no-count"); c != 1 || rem {
		t.Fatalf("expected counter unaffected by failed start, got (%d, %v)", c, rem)
	}
}

func TestWorkflowGuidanceFnPanicDoesNotLeakTask(t *testing.T) {
	mgr, proj := newTestManagerWithReminder(t, true, 2)
	info, err := mgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:         "rev",
		Project:          proj,
		WorkDir:          t.TempDir(),
		CommandLabel:     "review_code[diff]: panic-guidance",
		WorkflowGuidance: "fallback-guidance",
		WorkflowGuidanceFn: func() string {
			panic("simulated guidance panic")
		},
		Run: func(context.Context, io.Writer) (int, error) {
			return 0, nil
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG failed: %v", err)
	}
	if info.WorkflowGuidance != "fallback-guidance" {
		t.Fatalf("expected static fallback guidance after panic, got %q", info.WorkflowGuidance)
	}
	done, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second)
	if err != nil || done.Task.Status != BGStatusCompleted {
		t.Fatalf("expected in-process task to complete cleanly after WorkflowGuidanceFn panic, err=%v status=%q", err, done.Task.Status)
	}

	extInfo, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:         "rev",
		Project:          proj,
		WorkDir:          t.TempDir(),
		CommandLabel:     "review_code[diff]: external-panic-guidance",
		WorkflowGuidance: "ext-fallback",
		WorkflowGuidanceFn: func() string {
			panic("simulated external guidance panic")
		},
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "true"), nil, nil
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG failed: %v", err)
	}
	if extInfo.WorkflowGuidance != "ext-fallback" {
		t.Fatalf("expected external static fallback guidance after panic, got %q", extInfo.WorkflowGuidance)
	}
	extDone, err := mgr.WaitBG(context.Background(), extInfo.ID, 0, 4096, 5*time.Second)
	if err != nil || extDone.Task.Status != BGStatusCompleted {
		t.Fatalf("expected external task to complete cleanly after WorkflowGuidanceFn panic, err=%v status=%q", err, extDone.Task.Status)
	}
	mgr.Shutdown()
}

func TestWorkflowGuidanceFnNotEvaluatedOnCommitOrCapRejection(t *testing.T) {
	// 1. Post-Start commitBG failure must not evaluate WorkflowGuidanceFn.
	mgr, proj := newTestManagerWithReminder(t, true, 2)
	called := false
	_, err := mgr.launchBGTask(bgLaunchSpec{
		IDPrefix:     "rev",
		Kind:         BGTaskKindReview,
		Project:      proj,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: commit-fail",
		WorkflowGuidanceFn: func() string {
			called = true
			mgr.RecordReviewRound(proj, "feature/commit-fail")
			return "should-not-run"
		},
		Reserve: func(string) (func(string, *bgTask) error, func(), error) {
			return func(_ string, bt *bgTask) error {
				if bt != nil && bt.cmd != nil {
					_ = bt.cmd.Wait()
				}
				return errors.New("simulated commitBG failure")
			}, func() {}, nil
		},
		Prepare: func(ctx context.Context, _, _ string) (*bgPreparedCmd, error) {
			return &bgPreparedCmd{
				Cmd:         exec.CommandContext(ctx, "true"),
				RuntimeMode: runtime.ModeDirect,
			}, nil
		},
	})
	if err == nil {
		t.Fatal("expected launchBGTask error when commitBG fails")
	}
	if called {
		t.Fatal("WorkflowGuidanceFn must not be invoked when commitBG fails")
	}
	if c, rem := mgr.RecordReviewRound(proj, "feature/commit-fail"); c != 1 || rem {
		t.Fatalf("expected counter unaffected by commitBG failure, got (%d, %v)", c, rem)
	}

	// 2. MaxBGTasks admission rejection must not evaluate WorkflowGuidanceFn for
	// either StartExternalBG or StartInProcessBG.
	root := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	cappedMgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout:           10 * time.Second,
		MaxSyncTimeout:               30 * time.Second,
		MaxBGTasks:                   1,
		WorkflowGuidanceEnabled:      true,
		ReviewLessonReminderInterval: 2,
	})
	t.Cleanup(cappedMgr.Shutdown)

	started := make(chan struct{})
	release := make(chan struct{})
	blocker, err := cappedMgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "bg",
		Project:      proj,
		WorkDir:      t.TempDir(),
		CommandLabel: "slot-holder",
		Run: func(ctx context.Context, _ io.Writer) (int, error) {
			close(started)
			select {
			case <-release:
			case <-ctx.Done():
			}
			return 0, nil
		},
	})
	if err != nil {
		t.Fatalf("StartInProcessBG slot-holder failed: %v", err)
	}
	<-started
	defer func() {
		close(release)
		_, _ = cappedMgr.WaitBG(context.Background(), blocker.ID, 0, 4096, 5*time.Second)
	}()

	if _, err := cappedMgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      proj,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: cap-reject-ext",
		WorkflowGuidanceFn: func() string {
			cappedMgr.RecordReviewRound(proj, "feature/cap-reject")
			return "should-not-run"
		},
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "true"), nil, nil
		},
	}); err == nil {
		t.Fatal("expected StartExternalBG rejection when MaxBGTasks is full")
	}
	if _, err := cappedMgr.StartInProcessBG(InProcessBGOptions{
		IDPrefix:     "rev",
		Project:      proj,
		WorkDir:      t.TempDir(),
		CommandLabel: "review_code[diff]: cap-reject-inproc",
		WorkflowGuidanceFn: func() string {
			cappedMgr.RecordReviewRound(proj, "feature/cap-reject")
			return "should-not-run"
		},
		Run: func(context.Context, io.Writer) (int, error) {
			return 0, nil
		},
	}); err == nil {
		t.Fatal("expected StartInProcessBG rejection when MaxBGTasks is full")
	}
	if c, rem := cappedMgr.RecordReviewRound(proj, "feature/cap-reject"); c != 1 || rem {
		t.Fatalf("expected counter unaffected by MaxBGTasks rejection, got (%d, %v)", c, rem)
	}
}
