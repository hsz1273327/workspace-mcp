package task

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestWaitBGWithOptionsProgressHeartbeatsAndTimeoutCap(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/wait-test"
	projDir := filepath.Join(root, "github.com", "org", "wait-test")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout:     5 * time.Second,
		MaxSyncTimeout:         10 * time.Second,
		MaxBGTasks:             4,
		DefaultBGTimeout:       30 * time.Second,
		MaxBGTimeout:           time.Minute,
		DefaultBGWaitTimeout:   400 * time.Millisecond,
		MaxBGWaitTimeout:       600 * time.Millisecond,
		BGWaitProgressInterval: 60 * time.Millisecond,
	})
	t.Cleanup(mgr.Shutdown)

	started, err := mgr.StartBG(proj, proj, "echo start; sleep 3; echo end", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.KillBG(started.ID) })

	// 1. Per-client MaxWaitOverride caps explicit wait_timeout and emits progress heartbeats,
	// returning a graceful PollResult (still running, no error).
	var (
		mu     sync.Mutex
		events []WaitProgressEvent
	)
	t0 := time.Now()
	res, err := mgr.WaitBGWithOptions(context.Background(), started.ID, 0, 4096, WaitBGOptions{
		WaitTimeout:      5 * time.Second,
		MaxWaitOverride:  250 * time.Millisecond,
		ProgressInterval: 50 * time.Millisecond,
		OnProgress: func(ev WaitProgressEvent) {
			mu.Lock()
			events = append(events, ev)
			mu.Unlock()
		},
	})
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("WaitBGWithOptions returned unexpected error: %v", err)
	}
	if res == nil || res.Task.Status != BGStatusRunning {
		t.Fatalf("expected running PollResult after soft wait cap, got: %+v", res)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("expected per-client MaxWaitOverride (~250ms) to bound wait, took %v", elapsed)
	}
	mu.Lock()
	eventCount := len(events)
	mu.Unlock()
	if eventCount < 2 {
		t.Fatalf("expected at least 2 progress heartbeat events, got %d", eventCount)
	}
	for _, ev := range events {
		if ev.TaskID != started.ID || ev.WaitLimit != 250*time.Millisecond {
			t.Fatalf("unexpected progress event: %+v", ev)
		}
	}

	// 2. Omitted WaitTimeout (0) with smaller MaxWaitOverride clamps DefaultBGWaitTimeout smoothly.
	t1 := time.Now()
	res2, err := mgr.WaitBGWithOptions(context.Background(), started.ID, res.NextOffset, 4096, WaitBGOptions{
		MaxWaitOverride: 150 * time.Millisecond,
	})
	elapsed2 := time.Since(t1)
	if err != nil || res2 == nil || res2.Task.Status != BGStatusRunning {
		t.Fatalf("expected graceful PollResult on omitted wait with per-client cap, res=%+v err=%v", res2, err)
	}
	if elapsed2 > 800*time.Millisecond {
		t.Fatalf("expected omitted wait clamped to ~150ms, took %v", elapsed2)
	}

	// 3. Per-client MaxWaitOverride larger than global MaxBGWaitTimeout cannot exceed global cap.
	t2 := time.Now()
	res3, err := mgr.WaitBGWithOptions(context.Background(), started.ID, res2.NextOffset, 4096, WaitBGOptions{
		WaitTimeout:     10 * time.Second,
		MaxWaitOverride: 10 * time.Second,
	})
	elapsed3 := time.Since(t2)
	if err != nil || res3 == nil || res3.Task.Status != BGStatusRunning {
		t.Fatalf("expected graceful PollResult bounded by global MaxBGWaitTimeout, res=%+v err=%v", res3, err)
	}
	if elapsed3 > 1500*time.Millisecond {
		t.Fatalf("expected global MaxBGWaitTimeout (600ms) to cap wait, took %v", elapsed3)
	}
}
