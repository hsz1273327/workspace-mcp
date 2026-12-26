package task

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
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

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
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
		OnProgress: func(_ context.Context, ev WaitProgressEvent) {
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

func TestWaitBGWithOptionsEdgeCases(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/wait-edge"
	projDir := filepath.Join(root, "github.com", "org", "wait-edge")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	// Use default 5s BGWaitProgressInterval to verify adaptive cadence for short waits.
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout:   5 * time.Second,
		MaxSyncTimeout:       10 * time.Second,
		MaxBGTasks:           4,
		DefaultBGTimeout:     30 * time.Second,
		MaxBGTimeout:         time.Minute,
		DefaultBGWaitTimeout: 2 * time.Second,
		MaxBGWaitTimeout:     5 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	started, err := mgr.StartBG(proj, proj, "sleep 5", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	t.Cleanup(func() { _, _ = mgr.KillBG(started.ID) })

	// 1. Short effective wait (<= default 5s interval) still emits adaptive heartbeat.
	var (
		mu          sync.Mutex
		shortEvents int
	)
	res, err := mgr.WaitBGWithOptions(context.Background(), started.ID, 0, 4096, WaitBGOptions{
		WaitTimeout:     5 * time.Second,
		MaxWaitOverride: 350 * time.Millisecond,
		OnProgress: func(_ context.Context, _ WaitProgressEvent) {
			mu.Lock()
			shortEvents++
			mu.Unlock()
		},
	})
	if err != nil || res == nil || res.Task.Status != BGStatusRunning {
		t.Fatalf("short wait failed: res=%+v err=%v", res, err)
	}
	mu.Lock()
	gotShort := shortEvents
	mu.Unlock()
	if gotShort < 1 {
		t.Fatalf("expected adaptive heartbeat for 350ms wait under default 5s interval, got %d", gotShort)
	}

	// 2. Context cancellation returns promptly and emits no heartbeats after return.
	cancelCtx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(180 * time.Millisecond)
		cancel()
	}()
	var cancelEvents int
	t0 := time.Now()
	_, err = mgr.WaitBGWithOptions(cancelCtx, started.ID, 0, 4096, WaitBGOptions{
		WaitTimeout:      5 * time.Second,
		ProgressInterval: 50 * time.Millisecond,
		OnProgress: func(_ context.Context, _ WaitProgressEvent) {
			mu.Lock()
			cancelEvents++
			mu.Unlock()
		},
	})
	cancelElapsed := time.Since(t0)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if cancelElapsed > 1200*time.Millisecond {
		t.Fatalf("expected prompt return on ctx cancellation, took %v", cancelElapsed)
	}
	mu.Lock()
	countAtReturn := cancelEvents
	mu.Unlock()
	time.Sleep(150 * time.Millisecond)
	mu.Lock()
	countLater := cancelEvents
	mu.Unlock()
	if countLater != countAtReturn {
		t.Fatalf("expected no heartbeats after WaitBGWithOptions returned (atReturn=%d later=%d)", countAtReturn, countLater)
	}

	// 3. Slow/blocking OnProgress callback (respecting ctx) must not stall the wait deadline.
	var slowCalls int
	t1 := time.Now()
	resSlow, err := mgr.WaitBGWithOptions(context.Background(), started.ID, 0, 4096, WaitBGOptions{
		WaitTimeout:      5 * time.Second,
		MaxWaitOverride:  250 * time.Millisecond,
		ProgressInterval: 50 * time.Millisecond,
		OnProgress: func(cbCtx context.Context, _ WaitProgressEvent) {
			mu.Lock()
			slowCalls++
			mu.Unlock()
			<-cbCtx.Done()
		},
	})
	slowElapsed := time.Since(t1)
	if err != nil || resSlow == nil || resSlow.Task.Status != BGStatusRunning {
		t.Fatalf("slow callback wait failed: res=%+v err=%v", resSlow, err)
	}
	if slowElapsed > 1200*time.Millisecond {
		t.Fatalf("slow OnProgress stalled wait deadline: took %v", slowElapsed)
	}
	mu.Lock()
	gotSlowCalls := slowCalls
	mu.Unlock()
	if gotSlowCalls < 1 {
		t.Fatalf("expected slow OnProgress to have been invoked at least once")
	}

	// 4. Non-cooperative OnProgress callback (ignores ctx.Done()) must not block WaitBGWithOptions
	// indefinitely past effWait + progressShutdownGrace.
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	t2 := time.Now()
	resStuck, err := mgr.WaitBGWithOptions(context.Background(), started.ID, 0, 4096, WaitBGOptions{
		WaitTimeout:      5 * time.Second,
		MaxWaitOverride:  200 * time.Millisecond,
		ProgressInterval: 50 * time.Millisecond,
		OnProgress: func(_ context.Context, _ WaitProgressEvent) {
			<-release
		},
	})
	stuckElapsed := time.Since(t2)
	if err != nil || resStuck == nil || resStuck.Task.Status != BGStatusRunning {
		t.Fatalf("non-cooperative callback wait failed: res=%+v err=%v", resStuck, err)
	}
	if stuckElapsed > 1200*time.Millisecond {
		t.Fatalf("non-cooperative OnProgress stalled wait beyond grace window: took %v", stuckElapsed)
	}
}

func TestEffectiveWaitProgressInterval(t *testing.T) {
	cases := []struct {
		name            string
		override        time.Duration
		defaultInterval time.Duration
		effWait         time.Duration
		want            time.Duration
	}{
		{
			name:            "zero effWait disables ticker",
			defaultInterval: 5 * time.Second,
			effWait:         0,
			want:            0,
		},
		{
			name:            "explicit override smaller than effWait is used verbatim",
			override:        250 * time.Millisecond,
			defaultInterval: 5 * time.Second,
			effWait:         2 * time.Second,
			want:            250 * time.Millisecond,
		},
		{
			name:            "explicit override >= effWait suppresses heartbeats",
			override:        5 * time.Second,
			defaultInterval: 1 * time.Second,
			effWait:         2 * time.Second,
			want:            0,
		},
		{
			name:            "explicit override == effWait suppresses heartbeats",
			override:        2 * time.Second,
			defaultInterval: 1 * time.Second,
			effWait:         2 * time.Second,
			want:            0,
		},
		{
			name:            "default interval smaller than effWait is used verbatim",
			defaultInterval: 5 * time.Second,
			effWait:         25 * time.Second,
			want:            5 * time.Second,
		},
		{
			name:            "default interval >= effWait adapts to effWait/2",
			defaultInterval: 5 * time.Second,
			effWait:         3 * time.Second,
			want:            1500 * time.Millisecond,
		},
		{
			name:            "default interval == effWait adapts to effWait/2",
			defaultInterval: 2 * time.Second,
			effWait:         2 * time.Second,
			want:            1 * time.Second,
		},
		{
			name:            "adaptive fallback exactly hits minWaitProgressInterval",
			defaultInterval: 5 * time.Second,
			effWait:         2 * minWaitProgressInterval,
			want:            minWaitProgressInterval,
		},
		{
			name:            "adaptive fallback clamps to minWaitProgressInterval",
			defaultInterval: 5 * time.Second,
			effWait:         150 * time.Millisecond,
			want:            minWaitProgressInterval,
		},
		{
			name:            "effWait == minWaitProgressInterval disables ticker",
			defaultInterval: 5 * time.Second,
			effWait:         minWaitProgressInterval,
			want:            0,
		},
		{
			name:            "effWait <= minWaitProgressInterval disables ticker",
			defaultInterval: 5 * time.Second,
			effWait:         80 * time.Millisecond,
			want:            0,
		},
		{
			name:            "negative override falls back to default interval",
			override:        -1 * time.Second,
			defaultInterval: 5 * time.Second,
			effWait:         25 * time.Second,
			want:            5 * time.Second,
		},
		{
			name:            "negative override and non-positive default disable ticker",
			override:        -1 * time.Second,
			defaultInterval: -2 * time.Second,
			effWait:         25 * time.Second,
			want:            0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveWaitProgressInterval(tc.override, tc.defaultInterval, tc.effWait)
			if got != tc.want {
				t.Fatalf("effectiveWaitProgressInterval(%v, %v, %v) = %v, want %v",
					tc.override, tc.defaultInterval, tc.effWait, got, tc.want)
			}
		})
	}
}
