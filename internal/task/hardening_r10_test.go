package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestActiveLifecycleBlocksConcurrentSyncAndBG(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
	})
	defer mgr.Shutdown()

	_, release, releaseLifecycle, err := mgr.reserveDevContainerLifecycleBGSlot(repo, "github.com/org/repo", "rebuild")
	if err != nil {
		t.Fatalf("reserveDevContainerLifecycleBGSlot failed: %v", err)
	}
	// Simulate committed lifecycle task (releaseLifecycle remains held until completion).
	defer releaseLifecycle()

	if _, err := mgr.RunBash(context.Background(), "", "github.com/org/repo", "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "lifecycle") {
		t.Fatalf("expected RunBash to be rejected during active lifecycle, got: %v", err)
	}
	if _, err := mgr.StartBG("", "github.com/org/repo", "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "lifecycle") {
		t.Fatalf("expected StartBG to be rejected during active lifecycle, got: %v", err)
	}
	// Second concurrent lifecycle op on same repo must also be rejected.
	if _, _, _, err := mgr.reserveDevContainerLifecycleBGSlot(repo, "github.com/org/repo", "up"); err == nil {
		t.Fatalf("expected second concurrent lifecycle op to be rejected")
	}

	release()
	releaseLifecycle()

	// After lifecycle completes, RunBash succeeds.
	res, err := mgr.RunBash(context.Background(), "", "github.com/org/repo", "echo ok", 5*time.Second)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("expected RunBash to succeed after lifecycle release, got res=%+v err=%v", res, err)
	}
}

func TestShutdownCancelsInFlightSyncCommand(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 30 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
	})

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = mgr.RunBash(context.Background(), "", "github.com/org/repo", "sleep 30", 30*time.Second)
	}()

	// Wait briefly for the synchronous command to register and start.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(mgr.ActiveRepoRoots()) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	start := time.Now()
	mgr.Shutdown()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("in-flight RunBash did not terminate promptly after Shutdown()")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("Shutdown() took too long to cancel sync command: %v", elapsed)
	}
}

func TestConcurrentStaleCloneLockTakeover(t *testing.T) {
	lockFile := filepath.Join(t.TempDir(), "repo.clone.lock")
	if err := os.WriteFile(lockFile, []byte("crashed-owner"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(lockFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	startCh := make(chan struct{})
	tokens := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-startCh
			if tok, err := acquireCloneLock(lockFile, "github.com/org/repo", time.Hour); err == nil {
				tokens <- tok
			}
		}()
	}
	close(startCh)
	wg.Wait()
	close(tokens)

	winners := 0
	var winnerTok string
	for tok := range tokens {
		winners++
		winnerTok = tok
	}
	if winners != 1 {
		t.Fatalf("expected exactly 1 winner for concurrent stale lock takeover, got %d", winners)
	}
	releaseCloneLock(lockFile, winnerTok)
	if _, err := os.Stat(lockFile); !os.IsNotExist(err) {
		t.Fatalf("expected lock file removed after winner release, got: %v", err)
	}
}
