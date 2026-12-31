package procutil

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
)

// Sentinel errors returned by WaitWithContext when a ReapGuard's single-command
// lifecycle contract is violated.
var (
	// ErrWaitAlreadyInFlight is returned when WaitWithContext is called on a
	// ReapGuard that already has an active or completed cmd.Wait() for the command.
	ErrWaitAlreadyInFlight = errors.New("procutil: WaitWithContext already in flight or completed on this ReapGuard")
	// ErrGuardOwnerMismatch is returned when WaitWithContext is called with a
	// ReapGuard already bound to a different *os.Process.
	ErrGuardOwnerMismatch = errors.New("procutil: ReapGuard is already bound to a different command")
)

// reapState is the single monotonic lifecycle state of a ReapGuard.
// Why: Replacing scattered booleans (reaped, waitInFlight, pinOwnedByWaiter)
// with one monotonic enum makes illegal flag combinations unrepresentable and
// guarantees transitions only ever advance forward (next >= cur):
//
//	reapStateInit (0)
//	  ├──► reapStatePinned       (Pin attached a pidfd)
//	  ├──► reapStatePreReaped    (MarkReaped called before WaitWithContext)
//	  ├──► reapStateWaiting      (acquireForWait claimed waiter ownership)
//	  └──► reapStateReaped       (acquireForWait observed externally reaped cmd.ProcessState)
//
//	reapStatePinned (1)
//	  ├──► reapStatePinned       (same-cmd re-Pin)
//	  ├──► reapStatePreReaped    (MarkReaped called before WaitWithContext)
//	  ├──► reapStateWaiting      (acquireForWait claimed waiter ownership)
//	  └──► reapStateReaped       (acquireForWait observed externally reaped cmd.ProcessState)
//
//	reapStatePreReaped (2)       [MarkReaped called before WaitWithContext]
//	  ├──► reapStateReapingWait  (acquireForWait claimed single waiter for same cmd)
//	  └──► reapStateReaped       (acquireForWait on ProcessState != nil, or finishWait)
//
//	reapStateWaiting (3)         [cmd.Wait goroutine in flight; waiter owns pin]
//	  ├──► reapStateWaitFallback (bounded-fallback timeout detached & closed ownedPin)
//	  ├──► reapStateReapingWait  (MarkReaped called while cmd.Wait still in flight)
//	  └──► reapStateReaped       (waiter finished cmd.Wait)
//
//	reapStateWaitFallback (4)    [bounded-fallback closed ownedPin; cmd.Wait still blocked]
//	  ├──► reapStateReapingWait  (MarkReaped called while cmd.Wait still blocked)
//	  └──► reapStateReaped       (waiter finished cmd.Wait)
//
//	reapStateReapingWait (5)     [MarkReaped reached AND cmd.Wait still in flight]
//	  └──► reapStateReaped       (waiter finished cmd.Wait)
//
//	reapStateReaped (6)          [terminal: reaped, waiter completed]
type reapState uint8

const (
	reapStateInit reapState = iota
	reapStatePinned
	reapStatePreReaped
	reapStateWaiting
	reapStateWaitFallback
	reapStateReapingWait
	reapStateReaped
)

func (s reapState) isReaped() bool {
	return s == reapStatePreReaped || s == reapStateReapingWait || s == reapStateReaped
}

func (s reapState) isWaitInFlight() bool {
	return s == reapStateWaiting || s == reapStateWaitFallback || s == reapStateReapingWait
}

func (s reapState) canPin() bool {
	return s == reapStateInit || s == reapStatePinned
}

func (s reapState) canClosePinExternally() bool {
	return !s.isWaitInFlight()
}

// legalReapTransition enforces the explicit directed acyclic state graph above
// (rejecting both backward transitions and illegal forward skips such as
// PreReaped -> Waiting or Init -> WaitFallback).
func legalReapTransition(from, to reapState) bool {
	if from == to {
		return true
	}
	switch from {
	case reapStateInit, reapStatePinned:
		return to == reapStatePinned || to == reapStatePreReaped ||
			to == reapStateWaiting || to == reapStateReaped
	case reapStatePreReaped:
		return to == reapStateReapingWait || to == reapStateReaped
	case reapStateWaiting:
		return to == reapStateWaitFallback || to == reapStateReapingWait || to == reapStateReaped
	case reapStateWaitFallback:
		return to == reapStateReapingWait || to == reapStateReaped
	case reapStateReapingWait:
		return to == reapStateReaped
	case reapStateReaped:
		return false
	default:
		return false
	}
}

var closedWaitDone = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

// ReapGuard serializes child process reap completion with process-group signaling
// so concurrent Cancel() paths never send raw signals to a PID/PGID after Wait() returns.
// A ReapGuard is single-command and fail-closed: its lifecycle advances monotonically
// through reapState and never clears reaped or rebinds to a different command.
type ReapGuard struct {
	//Why: pinMu serializes Pin/ClosePin/acquireForWait sequences (detach old pin,
	// probe /proc/self/fd, open new pidfd, attach) so concurrent calls can never
	// leak a pidfd or alias each other in /proc/self/fd.
	// Lock order is strictly pinMu -> mu; DoIfNotReaped/MarkReaped only lock mu.
	pinMu            sync.Mutex
	mu               sync.Mutex
	state            reapState
	owner            *os.Process
	pin              *ProcessGroupPin
	waitDone         chan struct{}
	safePostReapKill atomic.Bool
}

// transitionLocked advances g.state along a legal edge of the monotonic
// lifecycle graph. Caller must hold g.mu.
func (g *ReapGuard) transitionLocked(next reapState) bool {
	if !legalReapTransition(g.state, next) {
		return false
	}
	g.state = next
	return true
}

// Pin opens a pidfd-backed ProcessGroupPin for cmd (when supported on this OS)
// and attaches it to the guard for lifecycle tracking until ClosePin releases it.
// DoIfNotReaped still strictly refuses raw -pid signaling once MarkReaped is called.
func (g *ReapGuard) Pin(cmd *exec.Cmd) bool {
	//Why: Avoid reading cmd.ProcessState before checking g.state under lock,
	// otherwise a concurrent Pin during cmd.Wait() triggers a data race.
	if g == nil || cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return false
	}
	g.pinMu.Lock()
	defer g.pinMu.Unlock()
	//Why: Validate state and single-command ownership BEFORE reading
	// cmd.ProcessState or mutating guard state so Pin during an in-flight wait,
	// after reap, or for a second command strictly fails closed.
	g.mu.Lock()
	if !g.state.canPin() || (g.owner != nil && g.owner != cmd.Process) || cmd.ProcessState != nil {
		g.mu.Unlock()
		return false
	}
	g.owner = cmd.Process
	//Why: Detach and close any previously attached pin for this same cmd BEFORE
	// evaluating ProcessKillSafeAfterReap so /proc/self/fd only observes Go's
	// internal os.Process pidfd and never aliases our own earlier pin.
	old := g.pin
	g.pin = nil
	g.mu.Unlock()
	old.Close()

	hasHandle := ProcessKillSafeAfterReap(cmd)
	pin := PinProcessGroup(cmd)
	safe := hasHandle && (runtime.GOOS != "linux" || pin.Pinned())

	g.mu.Lock()
	if g.state.canPin() && g.owner == cmd.Process {
		g.pin = pin
		g.safePostReapKill.Store(safe)
		if pin.Pinned() {
			g.transitionLocked(reapStatePinned)
		}
		g.mu.Unlock()
		return pin.Pinned()
	}
	g.mu.Unlock()
	pin.Close()
	return false
}

// SafePostReapKill reports whether Pin observed a race-free kernel handle for cmd.
func (g *ReapGuard) SafePostReapKill() bool {
	return g != nil && g.safePostReapKill.Load()
}

// Pinned reports whether an active ProcessGroupPin is currently attached.
func (g *ReapGuard) Pinned() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pin.Pinned()
}

// ClosePin detaches and closes any active ProcessGroupPin under pinMu -> mu so
// no concurrent DoIfNotReaped callback or Pin/WaitWithContext acquisition races
// with closing the pidfd. While a WaitWithContext waiter is in flight, ClosePin
// is a no-op and WaitWithContext owns pin teardown.
func (g *ReapGuard) ClosePin() {
	if g == nil {
		return
	}
	g.pinMu.Lock()
	defer g.pinMu.Unlock()
	g.mu.Lock()
	//Why: While WaitWithContext has a waiter in flight, a concurrent ClosePin
	// (e.g. from `if guard.Pin(cmd) { defer guard.ClosePin() }`) must not close
	// the waiter's ownedPin mid-wait and break SIGKILL fallback.
	if !g.state.canClosePinExternally() {
		g.mu.Unlock()
		return
	}
	pin := g.pin
	g.pin = nil
	g.mu.Unlock()
	pin.Close()
}

// MarkReaped records that the associated process has been reaped (or is about
// to be reaped), immediately blocking raw -pid signaling in DoIfNotReaped.
// Blocks until any in-flight DoIfNotReaped callback completes.
func (g *ReapGuard) MarkReaped() {
	if g == nil {
		return
	}
	g.mu.Lock()
	if g.state.isWaitInFlight() {
		g.transitionLocked(reapStateReapingWait)
	} else if g.state < reapStatePreReaped {
		g.transitionLocked(reapStatePreReaped)
	}
	g.mu.Unlock()
}

// IsReaped reports whether MarkReaped (or waiter completion) has been reached.
func (g *ReapGuard) IsReaped() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state.isReaped()
}

// WaitInFlight reports whether a WaitWithContext background cmd.Wait()
// goroutine is currently active for this guard (including after a
// bounded-fallback early return). Callers must not inspect cmd.ProcessState
// or reuse cmd while WaitInFlight() is true.
func (g *ReapGuard) WaitInFlight() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.state.isWaitInFlight()
}

// WaitDone returns a channel that is closed once the active WaitWithContext
// background cmd.Wait() goroutine has finished and the guard has reached
// terminal reapStateReaped. If no waiter is currently in flight, WaitDone
// returns an already-closed channel.
func (g *ReapGuard) WaitDone() <-chan struct{} {
	if g == nil {
		return closedWaitDone
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state.isWaitInFlight() && g.waitDone != nil {
		return g.waitDone
	}
	return closedWaitDone
}

// DoIfNotReaped runs fn while holding the guard's mutex iff the guard has not
// reached a reaped state yet, eliminating check-then-act races between reaping
// and signaling. Keep fn short and non-blocking (e.g. a single KillProcessGroup).
func (g *ReapGuard) DoIfNotReaped(fn func()) bool {
	if fn == nil {
		return false
	}
	if g == nil {
		fn()
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	//Why: Linux pidfd_open keeps struct pid alive for pidfd_send_signal, but does
	// NOT reserve the numeric PID/PGID in the PID namespace once cmd.Wait() reaps
	// the leader. Strictly refuse raw -pid signaling once reaped even if pinned.
	if g.state.isReaped() {
		return false
	}
	fn()
	return true
}

// detachPinForFallback releases WaitWithContext's ownedPin when returning early
// via the bounded-fallback timer while the background cmd.Wait() is still blocked.
// Keeps the guard in a waiter-in-flight state (reapStateWaitFallback or
// reapStateReapingWait) so concurrent Pin/WaitWithContext stay fail-closed.
func (g *ReapGuard) detachPinForFallback(owned *ProcessGroupPin) {
	if g != nil {
		g.mu.Lock()
		if owned != nil && g.pin == owned {
			g.pin = nil
		}
		if g.state == reapStateWaiting {
			g.transitionLocked(reapStateWaitFallback)
		}
		g.mu.Unlock()
	}
	owned.Close()
}

// finishWait atomically detaches owned and advances the guard to terminal
// reapStateReaped after cmd.Wait() returns, then idempotently closes owned.
func (g *ReapGuard) finishWait(owned *ProcessGroupPin) {
	if g != nil {
		g.mu.Lock()
		if owned != nil && g.pin == owned {
			g.pin = nil
		}
		g.transitionLocked(reapStateReaped)
		if g.waitDone != nil && g.waitDone != closedWaitDone {
			close(g.waitDone)
			g.waitDone = closedWaitDone
		}
		g.mu.Unlock()
	}
	owned.Close()
}

// acquireForWait resolves the active ReapGuard, invocation-owned pin, and
// safePostReapKill flag for WaitWithContext under callerGuard.pinMu -> mu.
// Returns ErrWaitAlreadyInFlight when callerGuard already has an active or
// completed waiter so WaitWithContext fails closed without spawning a duplicate
// cmd.Wait() goroutine.
func acquireForWait(cmd *exec.Cmd, callerGuard *ReapGuard) (*ReapGuard, *ProcessGroupPin, bool, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		//Why: Never clear reaped or issue raw -pid signaling for an unstarted
		// command; isolate onto a pre-reaped local guard so cmd.Wait() reports
		// its normal error.
		return &ReapGuard{state: reapStateReaped}, nil, false, nil
	}
	if callerGuard == nil {
		callerGuard = &ReapGuard{}
	}
	callerGuard.pinMu.Lock()
	defer callerGuard.pinMu.Unlock()

	callerGuard.mu.Lock()
	//Why: Enforce single-command ownership BEFORE checking ProcessState or
	// spawning a waiter so a mismatched-owner guard strictly fails closed
	// instead of silently running under a hidden local guard.
	if callerGuard.owner != nil && callerGuard.owner != cmd.Process {
		callerGuard.mu.Unlock()
		return nil, nil, false, ErrGuardOwnerMismatch
	}
	//Why: Check isWaitInFlight BEFORE reading cmd.ProcessState so a concurrent
	// WaitWithContext on the same guard fails closed immediately without racing
	// cmd.Wait() or spawning a duplicate waiter goroutine.
	if callerGuard.state.isWaitInFlight() {
		callerGuard.mu.Unlock()
		return nil, nil, false, ErrWaitAlreadyInFlight
	}
	//Why: Reject duplicate WaitWithContext on a guard that already finished
	// waiting for the same command (or has no owner bound) without re-running cmd.Wait().
	if callerGuard.state == reapStateReaped {
		callerGuard.mu.Unlock()
		return nil, nil, false, ErrWaitAlreadyInFlight
	}
	if cmd.ProcessState != nil {
		//Why: The command was already reaped externally; transition callerGuard
		// to terminal reapStateReaped and detach/close any attached pin so
		// DoIfNotReaped blocks raw -pid signaling and no pidfd leaks.
		stalePin := callerGuard.pin
		callerGuard.pin = nil
		if callerGuard.owner == nil {
			callerGuard.owner = cmd.Process
		}
		callerGuard.transitionLocked(reapStateReaped)
		callerGuard.mu.Unlock()
		stalePin.Close()
		return &ReapGuard{state: reapStateReaped}, nil, false, nil
	}

	existingPin := callerGuard.pin
	existingSafe := callerGuard.safePostReapKill.Load()
	pinMatched := existingPin.MatchesCmd(cmd)
	if callerGuard.owner == nil {
		callerGuard.owner = cmd.Process
	}
	//Why: Advance monotonically BEFORE unlocking mu to probe /proc/self/fd:
	// - Init/Pinned -> Waiting (concurrent MarkReaped advances to ReapingWait)
	// - PreReaped -> ReapingWait (keeps IsReaped()=true AND claims single waiter
	//   so concurrent WaitWithContext fails closed with ErrWaitAlreadyInFlight)
	if callerGuard.state == reapStatePreReaped {
		callerGuard.transitionLocked(reapStateReapingWait)
	} else {
		callerGuard.transitionLocked(reapStateWaiting)
	}
	callerGuard.waitDone = make(chan struct{})
	if pinMatched {
		callerGuard.mu.Unlock()
		return callerGuard, existingPin, existingSafe, nil
	}
	callerGuard.mu.Unlock()
	activeGuard := callerGuard

	//Why: Evaluate ProcessKillSafeAfterReap BEFORE PinProcessGroup opens our own
	// pidfd (while callerGuard.pinMu serializes Pin/ClosePin) so /proc/self/fd
	// only observes Go's internal os.Process pidfd.
	hasHandle := processKillSafeAfterReapInWaitFn(cmd)
	pin := pinProcessGroupInWaitFn(cmd)
	pinned := pin.Pinned()
	safePostReapKill := hasHandle && (runtime.GOOS != "linux" || pinned)

	var ownedPin *ProcessGroupPin
	activeGuard.mu.Lock()
	if !activeGuard.state.isReaped() {
		activeGuard.safePostReapKill.Store(safePostReapKill)
		if pinned {
			old := activeGuard.pin
			activeGuard.pin = pin
			activeGuard.mu.Unlock()
			old.Close()
			ownedPin = pin
		} else {
			activeGuard.mu.Unlock()
			pin.Close()
		}
	} else {
		activeGuard.mu.Unlock()
		pin.Close()
	}
	return activeGuard, ownedPin, safePostReapKill, nil
}
