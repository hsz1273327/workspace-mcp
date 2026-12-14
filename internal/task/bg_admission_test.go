package task

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStartBGConcurrentMaxBGTasksEnforced(t *testing.T) {
	mgr, proj := newTestManager(t, 2)
	defer mgr.Shutdown()

	const callers = 10
	var succeeded atomic.Int32
	var rejected atomic.Int32
	var wg sync.WaitGroup
	startGate := make(chan struct{})

	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startGate
			_, err := mgr.StartBG(proj, proj, "sleep 5", 10*time.Second)
			if err == nil {
				succeeded.Add(1)
				return
			}
			if strings.Contains(err.Error(), "maximum concurrent background tasks") {
				rejected.Add(1)
				return
			}
			t.Errorf("unexpected StartBG error: %v", err)
		}()
	}

	close(startGate)
	wg.Wait()

	if got := succeeded.Load(); got != 2 {
		t.Fatalf("expected exactly 2 concurrent StartBG tasks to succeed (MaxBGTasks=2), got %d (rejected=%d)", got, rejected.Load())
	}
	if got := rejected.Load(); got != callers-2 {
		t.Fatalf("expected %d rejected callers, got %d", callers-2, got)
	}
}

func TestStartExternalBGShutdownRaceAbortsChild(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	enteredPrepare := make(chan struct{})
	proceedPrepare := make(chan struct{})
	var onCompleteStatus atomic.Value

	errCh := make(chan error, 1)
	go func() {
		_, err := mgr.StartExternalBG(ExternalBGOptions{
			IDPrefix:     "ext",
			Project:      proj,
			RepoRoot:     repoDir,
			WorkDir:      repoDir,
			CommandLabel: "sleep race test",
			Timeout:      15 * time.Second,
			Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
				close(enteredPrepare)
				<-proceedPrepare
				return exec.CommandContext(ctx, "sleep", "30"), nil, nil
			},
			OnComplete: func(status BGStatus) {
				onCompleteStatus.Store(status)
			},
		})
		errCh <- err
	}()

	<-enteredPrepare
	mgr.Shutdown()
	close(proceedPrepare)

	err := <-errCh
	if err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected shutting down error when Shutdown races with StartExternalBG, got %v", err)
	}
	if tasks := mgr.ListBG(); len(tasks) != 0 {
		t.Fatalf("expected 0 registered tasks after shutdown race, got %d", len(tasks))
	}
	if st, ok := onCompleteStatus.Load().(BGStatus); !ok || st != BGStatusKilled {
		t.Fatalf("expected OnComplete(BGStatusKilled), got %v", onCompleteStatus.Load())
	}
}

func TestActiveRepoRootsIncludesPendingReservedBGTask(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	enteredPrepare := make(chan struct{})
	proceedPrepare := make(chan struct{})

	errCh := make(chan error, 1)
	go func() {
		_, err := mgr.StartExternalBG(ExternalBGOptions{
			IDPrefix:     "ext",
			Project:      proj,
			RepoRoot:     repoDir,
			WorkDir:      repoDir,
			CommandLabel: "pending root test",
			Timeout:      10 * time.Second,
			Prepare: func(_ context.Context) (*exec.Cmd, func(), error) {
				close(enteredPrepare)
				<-proceedPrepare
				return nil, nil, context.Canceled
			},
		})
		errCh <- err
	}()

	<-enteredPrepare

	// While Prepare is running (reserved but not yet committed), ActiveRepoRoots must include repoDir.
	active := mgr.ActiveRepoRoots()
	if _, ok := active[repoDir]; !ok {
		t.Fatalf("expected ActiveRepoRoots to contain reserved repoRoot %q, got %v", repoDir, active)
	}

	close(proceedPrepare)
	if err := <-errCh; err == nil {
		t.Fatal("expected Prepare error")
	}

	// Once Prepare fails and releaseBG runs, repoDir must be cleared from ActiveRepoRoots.
	after := mgr.ActiveRepoRoots()
	if _, ok := after[repoDir]; ok {
		t.Fatalf("expected ActiveRepoRoots to clear %q after failed reserve, got %v", repoDir, after)
	}
}
