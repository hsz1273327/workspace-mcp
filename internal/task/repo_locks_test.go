package task

import (
	"context"
	"strings"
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
