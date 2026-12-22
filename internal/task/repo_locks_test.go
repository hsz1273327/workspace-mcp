package task

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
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
		ReadOnly:     true,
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
			if err != nil {
				if !strings.Contains(err.Error(), "write operation is already in progress") {
					errCh <- err
					return
				}
				continue
			}
			rel()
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

	mgr.mu.Lock()
	syncLen := len(mgr.activeSync)
	readLen := len(mgr.activeRepoRead)
	writeLen := len(mgr.activeSyncGitWrite)
	mgr.mu.Unlock()
	if syncLen != 0 || readLen != 0 || writeLen != 0 {
		t.Fatalf("expected sync/read/write maps empty after concurrent loop, got activeSync=%d activeRepoRead=%d activeSyncGitWrite=%d", syncLen, readLen, writeLen)
	}
}

func TestConcurrentWriterRacesReviewDowngradeAndPrepare(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	// 1. Acquire write handoff lock for review preparation.
	downgradeToRead, releaseAll, err := mgr.BeginRepoWriteActivityWithHandoff(context.Background(), "github.com/org/repo")
	if err != nil {
		t.Fatalf("BeginRepoWriteActivityWithHandoff: %v", err)
	}

	// 2. Queue a concurrent repo writer that will immediately grab the write semaphore
	// the instant downgradeToRead() releases it (Race 1).
	writerAcquired := make(chan struct{})
	releaseWriterCh := make(chan struct{})
	writerErrCh := make(chan error, 1)
	go func() {
		rel, wErr := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo")
		if wErr != nil {
			writerErrCh <- wErr
			return
		}
		close(writerAcquired)
		<-releaseWriterCh
		rel()
		writerErrCh <- nil
	}()

	// Wait until the writer is queued on repoWriteWaiters so downgradeToRead hands directly to it.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mgr.mu.Lock()
		waiters := mgr.repoWriteWaiters[repoDir]
		mgr.mu.Unlock()
		if waiters > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for writer goroutine to enqueue on repoWriteWaiters")
		}
		time.Sleep(5 * time.Millisecond)
	}

	downgradeToRead()
	select {
	case <-writerAcquired:
	case wErr := <-writerErrCh:
		releaseAll()
		t.Fatalf("queued writer failed unexpectedly: %v", wErr)
	case <-time.After(2 * time.Second):
		releaseAll()
		t.Fatal("timed out waiting for queued writer to acquire write lock after downgradeToRead")
	}

	// 3. While the writer holds activeSyncGitWrite, start the ReadOnly review BG task and
	// pause inside Prepare so pendingReadOnlyBGRoots > 0 is observable (Race 1 + Race 2).
	prepareEntered := make(chan struct{})
	allowPrepareFinish := make(chan struct{})
	type startRes struct {
		info *BGTaskInfo
		err  error
	}
	startCh := make(chan startRes, 1)
	go func() {
		info, startErr := mgr.StartExternalBG(ExternalBGOptions{
			IDPrefix:     "rev",
			Kind:         BGTaskKindReview,
			ReadOnly:     true,
			Project:      "github.com/org/repo",
			RepoRoot:     repoDir,
			WorkDir:      repoDir,
			CommandLabel: "review_code[diff]: race-test",
			Timeout:      10 * time.Second,
			Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
				close(prepareEntered)
				<-allowPrepareFinish
				return exec.CommandContext(taskCtx, "sleep", "10"), nil, nil
			},
			OnComplete: func(_ BGStatus) {
				releaseAll()
			},
		})
		startCh <- startRes{info: info, err: startErr}
	}()

	select {
	case <-prepareEntered:
	case res := <-startCh:
		close(releaseWriterCh)
		releaseAll()
		t.Fatalf("StartExternalBG(ReadOnly) failed before entering Prepare while writer held lock: %v", res.err)
	case <-time.After(2 * time.Second):
		close(releaseWriterCh)
		releaseAll()
		t.Fatal("timed out waiting for StartExternalBG(ReadOnly) to enter Prepare")
	}

	// Release first writer, then launch a second writer WHILE review Prepare is still pending (Race 2).
	close(releaseWriterCh)
	if wErr := <-writerErrCh; wErr != nil {
		close(allowPrepareFinish)
		t.Fatalf("first writer returned error: %v", wErr)
	}
	rel2, wErr2 := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo")
	if wErr2 != nil {
		close(allowPrepareFinish)
		t.Fatalf("expected repo writer to succeed during pending ReadOnly review Prepare, got: %v", wErr2)
	}
	rel2()

	// Scoped dispatch must still be blocked during pending ReadOnly review Prepare.
	if _, sdErr := mgr.BeginScopedDispatch(repoDir); sdErr == nil {
		close(allowPrepareFinish)
		t.Fatal("expected BeginScopedDispatch to remain blocked during pending ReadOnly review Prepare")
	}

	close(allowPrepareFinish)
	res := <-startCh
	if res.err != nil {
		releaseAll()
		t.Fatalf("StartExternalBG(ReadOnly) failed: %v", res.err)
	}
	if _, kErr := mgr.KillBG(res.info.ID); kErr != nil {
		t.Fatalf("KillBG: %v", kErr)
	}
	_, _ = mgr.WaitBG(context.Background(), res.info.ID, 0, 1024, 5*time.Second)

	// Verify all coordination maps are clean after review finishes.
	mgr.mu.Lock()
	if len(mgr.pendingBGRoots) != 0 || len(mgr.pendingReadOnlyBGRoots) != 0 || len(mgr.activeSync) != 0 || len(mgr.activeRepoRead) != 0 || len(mgr.activeSyncGitWrite) != 0 {
		mgr.mu.Unlock()
		t.Fatalf("expected all coordination maps empty after review completion, got pending=%v pendingRO=%v sync=%v read=%v syncWrite=%v",
			mgr.pendingBGRoots, mgr.pendingReadOnlyBGRoots, mgr.activeSync, mgr.activeRepoRead, mgr.activeSyncGitWrite)
	}
	mgr.mu.Unlock()

	// 4. Verify non-ReadOnly task with "rev" prefix STILL blocks repo writes (no prefix-based exemption).
	nonRO, nonROErr := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "non-readonly-rev-prefix",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(taskCtx, "sleep", "10"), nil, nil
		},
	})
	if nonROErr != nil {
		t.Fatalf("StartExternalBG(non-ReadOnly): %v", nonROErr)
	}
	defer func() {
		_, _ = mgr.KillBG(nonRO.ID)
		_, _ = mgr.WaitBG(context.Background(), nonRO.ID, 0, 1024, 5*time.Second)
	}()
	if _, wErr := mgr.BeginRepoWriteActivityContext(context.Background(), "github.com/org/repo"); wErr == nil {
		t.Fatal("expected non-ReadOnly task with rev prefix to block BeginRepoWriteActivityContext")
	}
}

func TestLaunchBGTaskNilCmdRunsPreparedCleanupHooks(t *testing.T) {
	mgr, repoDir := newLifecycleTestManager(t)
	defer mgr.Shutdown()

	tmpDir, err := os.MkdirTemp(t.TempDir(), "nilcmd-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}

	var customCancelCalled, cleanupPreStartCalled, onCompleteCalled atomic.Int32
	var completedStatus BGStatus

	_, launchErr := mgr.launchBGTask(bgLaunchSpec{
		IDPrefix:     "bg",
		Kind:         BGTaskKindShell,
		Project:      "github.com/org/repo",
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "nil-cmd-cleanup-test",
		Timeout:      5 * time.Second,
		Prepare: func(_ context.Context, _, _ string) (*bgPreparedCmd, error) {
			return &bgPreparedCmd{
				Cmd:             nil,
				TempDir:         tmpDir,
				CustomCancel:    func() { customCancelCalled.Add(1) },
				CleanupPreStart: func() { cleanupPreStartCalled.Add(1) },
				OnComplete: func(status BGStatus) {
					completedStatus = status
					onCompleteCalled.Add(1)
				},
			}, nil
		},
	})
	if launchErr == nil {
		t.Fatal("expected error when Prepare returns nil Cmd")
	}
	if customCancelCalled.Load() != 1 || cleanupPreStartCalled.Load() != 1 || onCompleteCalled.Load() != 1 || completedStatus != BGStatusFailed {
		t.Fatalf("cleanup hooks not invoked properly: customCancel=%d cleanupPreStart=%d onComplete=%d status=%q",
			customCancelCalled.Load(), cleanupPreStartCalled.Load(), onCompleteCalled.Load(), completedStatus)
	}
	if _, statErr := os.Stat(tmpDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected TempDir %s to be removed, statErr=%v", tmpDir, statErr)
	}
}
