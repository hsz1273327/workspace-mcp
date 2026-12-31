package procutil

import (
	"context"
	"errors"
	"math/rand"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sleepCmd(seconds string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.Command("cmd", "/C", "ping -n 6 127.0.0.1 > nul")
	}
	return exec.Command("sleep", seconds)
}

func TestReapStateMonotonicTransitionTable(t *testing.T) {
	allStates := []reapState{
		reapStateInit,
		reapStatePinned,
		reapStatePreReaped,
		reapStateWaiting,
		reapStateWaitFallback,
		reapStateReapingWait,
		reapStateReaped,
	}

	wantAllowed := map[reapState]map[reapState]bool{
		reapStateInit: {
			reapStateInit: true, reapStatePinned: true, reapStatePreReaped: true,
			reapStateWaiting: true, reapStateReaped: true,
		},
		reapStatePinned: {
			reapStatePinned: true, reapStatePreReaped: true,
			reapStateWaiting: true, reapStateReaped: true,
		},
		reapStatePreReaped: {
			reapStatePreReaped: true, reapStateReapingWait: true, reapStateReaped: true,
		},
		reapStateWaiting: {
			reapStateWaiting: true, reapStateWaitFallback: true,
			reapStateReapingWait: true, reapStateReaped: true,
		},
		reapStateWaitFallback: {
			reapStateWaitFallback: true, reapStateReapingWait: true, reapStateReaped: true,
		},
		reapStateReapingWait: {
			reapStateReapingWait: true, reapStateReaped: true,
		},
		reapStateReaped: {
			reapStateReaped: true,
		},
	}

	for _, cur := range allStates {
		for _, next := range allStates {
			g := &ReapGuard{state: cur}
			ok := g.transitionLocked(next)
			allowed := wantAllowed[cur][next]
			if ok != allowed {
				t.Fatalf("transition %d -> %d: ok=%v, want %v (state=%d)", cur, next, ok, allowed, g.state)
			}
			if allowed && g.state != next {
				t.Fatalf("allowed transition %d -> %d left state=%d", cur, next, g.state)
			}
			if !allowed && g.state != cur {
				t.Fatalf("disallowed transition %d -> %d mutated state to %d", cur, next, g.state)
			}
		}
	}

	// Verify derived predicates across every state.
	wantReaped := map[reapState]bool{
		reapStatePreReaped:   true,
		reapStateReapingWait: true,
		reapStateReaped:      true,
	}
	wantInFlight := map[reapState]bool{
		reapStateWaiting:      true,
		reapStateWaitFallback: true,
		reapStateReapingWait:  true,
	}
	wantCanPin := map[reapState]bool{
		reapStateInit:   true,
		reapStatePinned: true,
	}
	for _, s := range allStates {
		if s.isReaped() != wantReaped[s] {
			t.Fatalf("state %d isReaped=%v, want %v", s, s.isReaped(), wantReaped[s])
		}
		if s.isWaitInFlight() != wantInFlight[s] {
			t.Fatalf("state %d isWaitInFlight=%v, want %v", s, s.isWaitInFlight(), wantInFlight[s])
		}
		if s.canPin() != wantCanPin[s] {
			t.Fatalf("state %d canPin=%v, want %v", s, s.canPin(), wantCanPin[s])
		}
		if s.canClosePinExternally() != !wantInFlight[s] {
			t.Fatalf("state %d canClosePinExternally=%v, want %v", s, s.canClosePinExternally(), !wantInFlight[s])
		}
	}
}

func TestReapGuardSingleCommandStickyReaped(t *testing.T) {
	cmd1 := sleepCmd("5")
	ConfigureManagedProcessGroup(cmd1)
	if err := cmd1.Start(); err != nil {
		t.Fatalf("cmd1.Start: %v", err)
	}
	defer func() {
		_ = cmd1.Process.Kill()
		_ = cmd1.Wait()
	}()

	cmd2 := sleepCmd("5")
	ConfigureManagedProcessGroup(cmd2)
	if err := cmd2.Start(); err != nil {
		t.Fatalf("cmd2.Start: %v", err)
	}
	defer func() {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()

	guard := &ReapGuard{}
	defer guard.ClosePin()
	_ = guard.Pin(cmd1)
	// Second command on same guard must be rejected even before reap.
	if guard.Pin(cmd2) {
		t.Fatalf("expected Pin(cmd2) on guard owned by cmd1 to fail")
	}

	guard.MarkReaped()
	if !guard.IsReaped() {
		t.Fatalf("expected IsReaped() == true after MarkReaped()")
	}
	if guard.Pin(cmd1) {
		t.Fatalf("expected Pin(cmd1) after MarkReaped() to fail")
	}
	if guard.Pin(cmd2) {
		t.Fatalf("expected Pin(cmd2) after MarkReaped() to fail")
	}
	ran := false
	if guard.DoIfNotReaped(func() { ran = true }) || ran {
		t.Fatalf("expected DoIfNotReaped to refuse callback after MarkReaped()")
	}
}

func TestWaitWithContextRejectsConcurrentWaitWithoutSpawningGoroutine(t *testing.T) {
	origWait := waitBeforeReapInWaitFn
	defer func() { waitBeforeReapInWaitFn = origWait }()

	entered := make(chan struct{})
	release := make(chan struct{})
	var hookCalls atomic.Int32
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool {
		if hookCalls.Add(1) == 1 {
			close(entered)
			<-release
		}
		return false
	}

	cmd := sleepCmd("5")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}

	guard := &ReapGuard{}
	ctx1, cancel1 := context.WithCancel(context.Background())
	defer cancel1()

	done1 := make(chan error, 1)
	go func() {
		err, _ := WaitWithContext(ctx1, cmd, guard, nil)
		done1 <- err
	}()

	<-entered

	// Concurrent WaitWithContext on the same guard must fail closed immediately
	// without spawning a second waiter goroutine or calling waitBeforeReapInWaitFn.
	err2, timedOut2 := WaitWithContext(context.Background(), cmd, guard, nil)
	if !errors.Is(err2, ErrWaitAlreadyInFlight) || timedOut2 {
		t.Fatalf("concurrent WaitWithContext = (err=%v, timedOut=%v), want (ErrWaitAlreadyInFlight, false)", err2, timedOut2)
	}
	if got := hookCalls.Load(); got != 1 {
		t.Fatalf("expected waitBeforeReapInWaitFn called once, got %d", got)
	}
	if guard.Pin(cmd) {
		t.Fatalf("expected Pin(cmd) to fail closed while waiter is in flight")
	}

	close(release)
	cancel1()
	if err1 := <-done1; err1 == nil {
		t.Fatalf("expected cancellation error from first WaitWithContext")
	}

	guard.mu.Lock()
	finalState := guard.state
	guard.mu.Unlock()
	if finalState != reapStateReaped {
		t.Fatalf("expected terminal reapStateReaped, got %d", finalState)
	}
}

func TestReapGuardMonotonicPropertyRandomizedSequences(t *testing.T) {
	rng := rand.New(rand.NewSource(20261231))

	// Part 1: 250 deterministic randomized state-machine operation sequences
	// asserting strict monotonicity, sticky reaped, and terminal pin invariants.
	for trial := 0; trial < 250; trial++ {
		g := &ReapGuard{}
		var prevState reapState
		wasReaped := false

		steps := 10 + rng.Intn(20)
		for step := 0; step < steps; step++ {
			op := rng.Intn(6)
			switch op {
			case 0: // MarkReaped
				g.MarkReaped()
			case 1: // ClosePin
				g.ClosePin()
			case 2: // DoIfNotReaped
				called := false
				ok := g.DoIfNotReaped(func() { called = true })
				if wasReaped && (ok || called) {
					t.Fatalf("trial %d step %d: DoIfNotReaped ran after reaped", trial, step)
				}
			case 3: // Simulated enter waiting (only if not yet waiting/reaped)
				g.mu.Lock()
				if g.state.canPin() {
					g.transitionLocked(reapStateWaiting)
				}
				g.mu.Unlock()
			case 4: // detachPinForFallback
				g.detachPinForFallback(nil)
			case 5: // finishWait
				g.finishWait(nil)
			}

			g.mu.Lock()
			cur := g.state
			g.mu.Unlock()
			if cur < prevState {
				t.Fatalf("trial %d step %d: non-monotonic state transition %d -> %d", trial, step, prevState, cur)
			}
			prevState = cur
			if wasReaped && !g.IsReaped() {
				t.Fatalf("trial %d step %d: IsReaped regressed from true to false", trial, step)
			}
			if g.IsReaped() {
				wasReaped = true
			}
		}
		g.finishWait(nil)
		if !g.IsReaped() || g.Pinned() {
			t.Fatalf("trial %d: expected terminal reaped & unpinned state", trial)
		}
	}

	// Part 2: Concurrent goroutine interleaving under -race on real commands.
	for i := 0; i < 12; i++ {
		cmd := sleepCmd("5")
		ConfigureManagedProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatalf("iter %d cmd.Start: %v", i, err)
		}
		guard := &ReapGuard{}
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_, _ = WaitWithContext(ctx, cmd, guard, nil)
		}()
		go func() {
			defer wg.Done()
			_ = guard.Pin(cmd)
			guard.ClosePin()
		}()
		go func() {
			defer wg.Done()
			_, _ = WaitWithContext(ctx, cmd, guard, nil)
		}()
		go func() {
			defer wg.Done()
			guard.DoIfNotReaped(func() {})
			if i%2 == 0 {
				guard.MarkReaped()
			}
		}()
		wg.Wait()
		cancel()
		guard.ClosePin()

		if !guard.IsReaped() {
			t.Fatalf("iter %d: expected IsReaped() after concurrent WaitWithContext", i)
		}
		if guard.Pinned() {
			t.Fatalf("iter %d: expected Pinned() == false after concurrent WaitWithContext", i)
		}
	}
}

func TestWaitWithContextRejectsMismatchedGuardOwner(t *testing.T) {
	origWait := waitBeforeReapInWaitFn
	defer func() { waitBeforeReapInWaitFn = origWait }()

	var waitHookCalls atomic.Int32
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool {
		waitHookCalls.Add(1)
		return false
	}

	cmd1 := sleepCmd("5")
	ConfigureManagedProcessGroup(cmd1)
	if err := cmd1.Start(); err != nil {
		t.Fatalf("cmd1.Start: %v", err)
	}
	defer func() {
		_ = cmd1.Process.Kill()
		_ = cmd1.Wait()
	}()

	cmd2 := sleepCmd("5")
	ConfigureManagedProcessGroup(cmd2)
	if err := cmd2.Start(); err != nil {
		t.Fatalf("cmd2.Start: %v", err)
	}
	defer func() {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()

	guard := &ReapGuard{}
	defer guard.ClosePin()
	_ = guard.Pin(cmd1)

	err, timedOut := WaitWithContext(context.Background(), cmd2, guard, nil)
	if !errors.Is(err, ErrGuardOwnerMismatch) || timedOut {
		t.Fatalf("WaitWithContext(mismatched owner) = (err=%v, timedOut=%v), want (ErrGuardOwnerMismatch, false)", err, timedOut)
	}
	if got := waitHookCalls.Load(); got != 0 {
		t.Fatalf("expected waitBeforeReapInWaitFn not called on owner mismatch, got %d", got)
	}
	if guard.IsReaped() {
		t.Fatalf("expected cmd1 guard not marked reaped by rejected cmd2 wait")
	}
}
