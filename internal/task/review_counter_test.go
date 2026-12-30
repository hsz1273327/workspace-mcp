package task

import (
	"context"
	"fmt"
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
