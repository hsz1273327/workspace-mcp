package task

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBeginRepoWriteActivityContextMutuallyExcludesCommands(t *testing.T) {
	mgr, _ := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	// 1. Holding BeginRepoWriteActivityContext must block RunBash and StartBG on the same repo.
	releaseWrite, err := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo")
	if err != nil {
		t.Fatalf("BeginRepoWriteActivityContext: %v", err)
	}
	if _, bashErr := mgr.RunBash(context.Background(), "github.com/org/repo", "github.com/org/repo", "echo hi", 5*time.Second); bashErr == nil || !strings.Contains(bashErr.Error(), "write operation") {
		t.Fatalf("expected RunBash to be rejected while repo write activity is held, got: %v", bashErr)
	}
	if _, bgErr := mgr.StartBG("github.com/org/repo", "github.com/org/repo", "sleep 1", 5*time.Second); bgErr == nil || !strings.Contains(bgErr.Error(), "write operation") {
		t.Fatalf("expected StartBG to be rejected while repo write activity is held, got: %v", bgErr)
	}
	releaseWrite()

	// 2. While StartBG is running on the repo, BeginRepoWriteActivityContext must reject immediately.
	bgInfo, err := mgr.StartBG("github.com/org/repo", "github.com/org/repo", "sleep 10", 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	if _, wErr := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo"); wErr == nil {
		t.Fatal("expected BeginRepoWriteActivityContext to reject while a BG task is running on the repo")
	}
	if _, kErr := mgr.KillBG(bgInfo.ID); kErr != nil {
		t.Fatalf("KillBG: %v", kErr)
	}
	_, _ = mgr.WaitBG(context.Background(), bgInfo.ID, 0, 1024, 5*time.Second)

	// 3. BeginRepoWriteActivityWithHandoff blocks RunBash before downgradeToRead, allows RunBash after
	// downgradeToRead, and still blocks BeginScopedDispatch until releaseAll.
	downgradeToRead, releaseAll, err := mgr.BeginRepoWriteActivityWithHandoff(context.Background(), "github.com/org/repo")
	if err != nil {
		t.Fatalf("BeginRepoWriteActivityWithHandoff: %v", err)
	}
	defer releaseAll()

	if _, bashErr := mgr.RunBash(context.Background(), "github.com/org/repo", "github.com/org/repo", "echo before", 5*time.Second); bashErr == nil {
		t.Fatal("expected RunBash to be blocked before downgradeToRead")
	}
	downgradeToRead()

	res, bashErr := mgr.RunBash(context.Background(), "github.com/org/repo", "github.com/org/repo", "echo after", 5*time.Second)
	if bashErr != nil || res == nil || res.ExitCode != 0 {
		t.Fatalf("expected RunBash to succeed after downgradeToRead, got res=%+v err=%v", res, bashErr)
	}
	repoRoot, _ := mgr.guard.Resolve("github.com/org/repo")
	if _, sdErr := mgr.BeginScopedDispatch(repoRoot); sdErr == nil {
		t.Fatal("expected BeginScopedDispatch to remain blocked by downgraded read slot until releaseAll")
	}
	releaseAll()

	releaseSD, sdErr := mgr.BeginScopedDispatch(repoRoot)
	if sdErr != nil {
		t.Fatalf("expected BeginScopedDispatch to succeed after releaseAll, got: %v", sdErr)
	}
	releaseSD()
}

func TestOverlappingPendingBGTaskRootsCleanedUp(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	_, release1, err := mgr.reserveBGSlotWithID("bg-overlap-1", repoDir, nil)
	if err != nil {
		t.Fatalf("reserveBGSlot 1: %v", err)
	}
	_, release2, err := mgr.reserveBGSlotWithID("bg-overlap-2", repoDir, nil)
	if err != nil {
		release1()
		t.Fatalf("reserveBGSlot 2: %v", err)
	}

	// Release first reservation while second is still pending; first task ID must be removed immediately.
	release1()
	mgr.mu.Lock()
	_, has1 := mgr.pendingBGTaskRoots["bg-overlap-1"]
	_, has2 := mgr.pendingBGTaskRoots["bg-overlap-2"]
	cnt := mgr.pendingBGRoots[repoDir]
	mgr.mu.Unlock()
	if has1 || !has2 || cnt != 1 {
		t.Fatalf("after releasing first pending slot: has1=%v has2=%v pendingCount=%d, want false/true/1", has1, has2, cnt)
	}

	release2()
	mgr.mu.Lock()
	rootsLen := len(mgr.pendingBGRoots)
	taskRootsLen := len(mgr.pendingBGTaskRoots)
	mgr.mu.Unlock()
	if rootsLen != 0 || taskRootsLen != 0 {
		t.Fatalf("expected pendingBGRoots and pendingBGTaskRoots empty after both settle, got %d and %d", rootsLen, taskRootsLen)
	}
}

func TestAsyncReviewBGTaskWithDowngradedReadSlotAllowsRepoWrites(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	downgradeToRead, releaseAll, err := mgr.BeginRepoWriteActivityWithHandoff(context.Background(), "github.com/org/repo")
	if err != nil {
		t.Fatalf("BeginRepoWriteActivityWithHandoff: %v", err)
	}
	downgradeToRead()

	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         BGTaskKindReview,
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "review_code[diff]: test",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.CommandContext(taskCtx, "sleep", "10")
			return cmd, nil, nil
		},
		OnComplete: func(_ BGStatus) {
			releaseAll()
		},
	})
	if err != nil {
		releaseAll()
		t.Fatalf("StartExternalBG(review): %v", err)
	}
	defer func() {
		_, _ = mgr.KillBG(info.ID)
		_, _ = mgr.WaitBG(context.Background(), info.ID, 0, 1024, 5*time.Second)
	}()

	// Concurrent repo writer (apply_patch / shared_assets import) must succeed while async review is running.
	releaseWriter, wErr := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo")
	if wErr != nil {
		t.Fatalf("expected BeginRepoWriteActivityContext to succeed during running async review, got: %v", wErr)
	}
	releaseWriter()

	// Scoped dispatch must still be blocked by the review's downgraded read slot.
	if _, sdErr := mgr.BeginScopedDispatch(repoDir); sdErr == nil {
		t.Fatal("expected BeginScopedDispatch to remain blocked while async review is running")
	}

	if _, kErr := mgr.KillBG(info.ID); kErr != nil {
		t.Fatalf("KillBG(review): %v", kErr)
	}
	_, _ = mgr.WaitBG(context.Background(), info.ID, 0, 1024, 5*time.Second)

	// Once review completes and OnComplete runs releaseAll, scoped dispatch must succeed.
	releaseSD, sdErr := mgr.BeginScopedDispatch(repoDir)
	if sdErr != nil {
		t.Fatalf("expected BeginScopedDispatch to succeed after async review completion, got: %v", sdErr)
	}
	releaseSD()
}

func TestConcurrentReadSlotReleaseAndWriterNoSpuriousConflict(t *testing.T) {
	mgr, _ := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	const iterations = 200
	var wg sync.WaitGroup
	errCh := make(chan error, 4)

	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			rel, err := mgr.BeginRepoReadActivity("github.com/org/repo")
			if err == nil {
				rel()
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < iterations; i++ {
			rel, err := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo")
			if err != nil {
				errCh <- err
				return
			}
			rel()
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("unexpected writer conflict during concurrent read-slot release: %v", err)
	}
}
