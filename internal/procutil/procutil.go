package procutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Package-level hooks overridable in tests to exercise unpinned and WaitBeforeReap paths.
var (
	pinProcessGroupInWaitFn          = PinProcessGroup
	waitBeforeReapInWaitFn           = WaitBeforeReap
	osProcessKillSafeAfterReapFn     = OSProcessKillSafeAfterReap
	processHasKernelHandleFn         = processHasKernelHandle
	processKillSafeAfterReapInWaitFn = ProcessKillSafeAfterReap
	linuxPidfdUsableFn               = linuxPidfdUsable
	processKillFallbackFn            = func(cmd *exec.Cmd) error { return cmd.Process.Kill() }
)

// OSProcessKillSafeAfterReap reports whether Go's os.Process.Kill() is guaranteed
// free of post-reap PID-reuse races on the current platform (Windows uses a process
// HANDLE; Linux requires usable pidfd support so Go does not fall back to raw PID signaling).
func OSProcessKillSafeAfterReap() bool {
	if runtime.GOOS == "windows" {
		return true
	}
	if runtime.GOOS == "linux" {
		return linuxPidfdUsableFn()
	}
	return false
}

// ProcessKillSafeAfterReap reports whether Go's os.Process.Kill() is guaranteed
// free of post-reap PID-reuse races for this specific started cmd.
// Why: Even when pidfd_open/pidfd_send_signal/waitid succeed, Go's os.Process
// only uses pidfd-backed Kill() when os.StartProcess (clone(CLONE_PIDFD)) actually
// obtained a kernel handle for cmd.Process. Verifying Go's actual kernel handle
// (Windows HANDLE or Linux /proc/self/fd pidfd) ensures we never assume pidfd-backed
// Kill() when Go fell back to raw numeric PIDs.
// Callers must evaluate this after cmd.Start() and BEFORE PinProcessGroup(cmd) or
// cmd.Wait().
func ProcessKillSafeAfterReap(cmd *exec.Cmd) bool {
	if !osProcessKillSafeAfterReapFn() {
		return false
	}
	return processHasKernelHandleFn(cmd)
}

const (
	defaultCmdWaitDelay    = 2 * time.Second
	defaultOutputStderrCap = 32 << 10
)

// ExtractExitCode returns the exit code for a completed command, handling
// exec.ErrWaitDelay by falling back to cmd.ProcessState.ExitCode() when available.
func ExtractExitCode(cmd *exec.Cmd, err error) int {
	if err == nil {
		return 0
	}
	//Why: When a child exits cleanly while a leaked descendant still holds stdout/stderr
	// pipes open past WaitDelay, os/exec returns exec.ErrWaitDelay even though ProcessState
	// records the authoritative exit code.
	if errors.Is(err, exec.ErrWaitDelay) && cmd != nil && cmd.ProcessState != nil {
		return cmd.ProcessState.ExitCode()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// ReapGuard serializes child process reap completion with process-group signaling
// so concurrent Cancel() paths never send raw signals to a PID/PGID after Wait() returns.
// A ReapGuard is single-command and fail-closed: once bound to a started *os.Process
// or marked reaped, it never clears reaped or rebinds to a different command.
type ReapGuard struct {
	//Why: pinMu serializes Pin's unlock-probe-relock sequence (detach old pin,
	// probe /proc/self/fd, open new pidfd, attach) so concurrent same-command
	// Pin calls can never leak a pidfd or alias each other in /proc/self/fd.
	// Lock order is strictly pinMu -> mu; DoIfNotReaped/MarkReaped only lock mu.
	pinMu            sync.Mutex
	mu               sync.Mutex
	reaped           bool
	//Why: Decouple waiter-in-flight state (waitInFlight) from waiter pin
	// ownership (pinOwnedByWaiter): on WaitWithContext bounded-fallback return,
	// ownedPin is closed and pinOwnedByWaiter is cleared to prevent pidfd leaks,
	// while waitInFlight remains true until the background cmd.Wait() returns
	// and calls MarkReaped() so concurrent Pin/acquirePinForWait stay fail-closed
	// without racing on cmd.ProcessState or pinning a recycled PID.
	waitInFlight     bool
	pinOwnedByWaiter bool
	owner            *os.Process
	pin              *ProcessGroupPin
	safePostReapKill atomic.Bool
}

// Pin opens a pidfd-backed ProcessGroupPin for cmd (when supported on this OS)
// and attaches it to the guard for lifecycle tracking until ClosePin releases it.
// DoIfNotReaped still strictly refuses raw -pid signaling once MarkReaped is called.
func (g *ReapGuard) Pin(cmd *exec.Cmd) bool {
	//Why: Avoid reading cmd.ProcessState before checking g.waitInFlight under
	// lock, otherwise a concurrent Pin during cmd.Wait() triggers a data race.
	if g == nil || cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return false
	}
	g.pinMu.Lock()
	defer g.pinMu.Unlock()
	//Why: Validate live cmd and enforce single-command sticky-reaped semantics
	// BEFORE mutating guard state so calling Pin on a nil, unstarted, already-reaped,
	// or second command can never clear reaped or re-open stale Cancel closures.
	g.mu.Lock()
	//Why: While WaitWithContext has a waiter in flight (waitInFlight), Pin must
	// strictly fail closed without reading cmd.ProcessState or opening a sibling
	// pidfd mid-wait.
	if g.reaped || g.waitInFlight || (g.owner != nil && g.owner != cmd.Process) || cmd.ProcessState != nil {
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
	if !g.reaped && !g.waitInFlight && g.owner == cmd.Process {
		g.pin = pin
		g.safePostReapKill.Store(safe)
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
// with closing the pidfd. While WaitWithContext owns the pin (pinOwnedByWaiter),
// ClosePin is a no-op and the waiter closes the pin before waitDone returns.
func (g *ReapGuard) ClosePin() {
	if g == nil {
		return
	}
	g.pinMu.Lock()
	defer g.pinMu.Unlock()
	g.mu.Lock()
	//Why: While WaitWithContext owns this guard's pin (pinOwnedByWaiter), a concurrent
	// ClosePin (for example from `if guard.Pin(cmd) { defer guard.ClosePin() }`)
	// must not close the waiter's ownedPin mid-wait and break SIGKILL fallback.
	if g.pinOwnedByWaiter {
		g.mu.Unlock()
		return
	}
	pin := g.pin
	g.pin = nil
	g.mu.Unlock()
	pin.Close()
}

// closePinIfSame detaches owned from g only if g.pin still points to owned,
// and always closes owned.
func (g *ReapGuard) closePinIfSame(owned *ProcessGroupPin) {
	if owned == nil {
		return
	}
	if g != nil {
		g.mu.Lock()
		if g.pin == owned {
			g.pin = nil
		}
		g.mu.Unlock()
	}
	owned.Close()
}

// MarkReaped records that the associated process has been reaped.
// Blocks until any in-flight DoIfNotReaped callback completes.
func (g *ReapGuard) MarkReaped() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.reaped = true
	g.mu.Unlock()
}

// IsReaped reports whether MarkReaped has been called.
func (g *ReapGuard) IsReaped() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.reaped
}

// DoIfNotReaped runs fn while holding the guard's mutex iff MarkReaped has not
// been called yet, eliminating check-then-act races between reaping and signaling.
// Keep fn short and non-blocking (e.g. a single KillProcessGroup syscall).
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
	// the leader. Strictly refuse raw -pid signaling once MarkReaped() is called
	// even when a pidfd pin is attached.
	if g.reaped {
		return false
	}
	fn()
	return true
}

// ConfigureManagedProcessGroup configures cmd's process group and WaitDelay like
// ConfigureProcessGroup, then clears cmd.Cancel so os/exec does not invoke an
// immediate cancel callback on ctx cancellation ahead of WaitWithContext or manual
// ReapGuard-protected KillProcessGroupOrProcess.
//
// Callers should construct cmd with exec.Command (not exec.CommandContext) so
// os/exec never starts its internal watchCtx goroutine with WaitDelay. WaitDelay
// remains set as a bounded I/O drain safeguard so descendants that escape the
// process group (setsid/setpgid) and hold stdout/stderr open cannot hang cmd.Wait()
// indefinitely.
func ConfigureManagedProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	ConfigureProcessGroup(cmd)
	//Why: Clearing cmd.Cancel before cmd.Start prevents os/exec's immediate ctx-cancel
	// callback from racing ahead of WaitWithContext/watchBGTask's full process-group
	// teardown (-pid) under ReapGuard, while keeping WaitDelay for bounded I/O draining
	// against escaped descendants holding stdio pipes open.
	cmd.Cancel = nil
}

// acquirePinForWait resolves the active ReapGuard, invocation-owned pin, and
// safePostReapKill flag for WaitWithContext while holding callerGuard.pinMu
// (strict lock order pinMu -> mu) so concurrent Pin(cmd) and WaitWithContext
// calls never overlap /proc/self/fd probes or overwrite each other's pidfd.
func acquirePinForWait(cmd *exec.Cmd, callerGuard *ReapGuard) (*ReapGuard, *ProcessGroupPin, bool) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		//Why: Never clear reaped or issue raw -pid signaling for an unstarted or
		// already-reaped command; isolate onto a pre-reaped local guard.
		return &ReapGuard{reaped: true}, nil, false
	}
	if callerGuard == nil {
		callerGuard = &ReapGuard{}
	}
	callerGuard.pinMu.Lock()
	defer callerGuard.pinMu.Unlock()

	callerGuard.mu.Lock()
	//Why: Check waitInFlight BEFORE reading cmd.ProcessState so a concurrent
	// WaitWithContext on the same guard fails closed without racing cmd.Wait().
	if callerGuard.waitInFlight || cmd.ProcessState != nil {
		callerGuard.mu.Unlock()
		return &ReapGuard{reaped: true}, nil, false
	}
	mismatchedOrReaped := callerGuard.reaped || (callerGuard.owner != nil && callerGuard.owner != cmd.Process)
	existingPin := callerGuard.pin
	existingSafe := callerGuard.safePostReapKill.Load()
	pinMatched := existingPin.MatchesCmd(cmd)
	transferredPin := false
	if mismatchedOrReaped {
		//Why: If the caller already pinned THIS exact cmd and then called
		// MarkReaped() before WaitWithContext, atomically detach and transfer
		// ownership of that open pidfd pin to the isolated local guard instead
		// of leaving it open in /proc/self/fd while re-probing.
		if pinMatched {
			callerGuard.pin = nil
			transferredPin = true
		}
	} else {
		if callerGuard.owner == nil {
			callerGuard.owner = cmd.Process
		}
		//Why: Claim waitInFlight and pinOwnedByWaiter inside the same mu critical
		// section as MatchesCmd so a concurrent ClosePin cannot close existingPin
		// between validation and waiter ownership claim.
		if pinMatched {
			callerGuard.waitInFlight = true
			callerGuard.pinOwnedByWaiter = true
		}
	}
	callerGuard.mu.Unlock()

	activeGuard := callerGuard
	if mismatchedOrReaped {
		localGuard := &ReapGuard{owner: cmd.Process}
		if transferredPin {
			localGuard.pin = existingPin
			localGuard.waitInFlight = true
			localGuard.pinOwnedByWaiter = true
			localGuard.safePostReapKill.Store(existingSafe)
			return localGuard, existingPin, existingSafe
		}
		activeGuard = localGuard
	} else if pinMatched {
		return activeGuard, existingPin, existingSafe
	}

	//Why: Evaluate ProcessKillSafeAfterReap BEFORE PinProcessGroup opens our own
	// pidfd (while callerGuard.pinMu prevents concurrent Pin(cmd) calls) so
	// /proc/self/fd inspection only observes Go's internal os.Process pidfd.
	hasHandle := processKillSafeAfterReapInWaitFn(cmd)
	pin := pinProcessGroupInWaitFn(cmd)
	pinned := pin.Pinned()
	safePostReapKill := hasHandle && (runtime.GOOS != "linux" || pinned)

	var ownedPin *ProcessGroupPin
	activeGuard.mu.Lock()
	activeGuard.waitInFlight = true
	if !activeGuard.reaped {
		activeGuard.safePostReapKill.Store(safePostReapKill)
		if pinned {
			old := activeGuard.pin
			activeGuard.pin = pin
			activeGuard.pinOwnedByWaiter = true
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
	return activeGuard, ownedPin, safePostReapKill
}

// WaitWithContext waits for a started cmd while honoring ctx cancellation by killing
// the entire process group (-pid) under reaped (creating a local ReapGuard when nil).
// Callers should configure cmd with ConfigureManagedProcessGroup before Start so
// os/exec's watchCtx does not race ahead of full process-group teardown.
func WaitWithContext(ctx context.Context, cmd *exec.Cmd, reaped *ReapGuard, onCancel func()) (error, bool) {
	if cmd == nil {
		return errors.New("procutil: nil command"), false
	}
	reaped, ownedPin, safePostReapKill := acquirePinForWait(cmd, reaped)
	var leaderExited atomic.Bool
	waitDone := make(chan error, 1)
	waitBeforeReapFn := waitBeforeReapInWaitFn
	go func() {
		//Why: Always run WaitBeforeReap before cmd.Wait() (even when pidfd_open
		// succeeded), because Linux pidfd does not reserve numeric PID/PGID after reap.
		// Quiescing lingering same-PGID descendants while the leader is still an
		// un-reaped zombie guarantees zero PID-reuse races and prevents descendants
		// from leaking or stalling WaitDelay after MarkReaped() blocks raw -pid kills.
		if waitBeforeReapFn(cmd) {
			KillProcessGroupOrProcess(cmd, syscall.SIGKILL)
			leaderExited.Store(true)
			reaped.MarkReaped()
		} else if safePostReapKill {
			//Why: WaitBeforeReap is unavailable, but this OS guarantees race-free
			// os.Process.Kill() concurrently with cmd.Wait() (Windows HANDLE / Linux
			// pidfd). Mark reaped BEFORE cmd.Wait() so cancellation falls back to
			// cmd.Process.Kill() instead of racing raw kill(-pid) with kernel reap.
			reaped.MarkReaped()
		}
		//Why: When WaitBeforeReap fails on platforms without race-free post-reap
		// os.Process.Kill() (e.g. Darwin/BSD under kqueue FD exhaustion or Solaris/AIX),
		// leave reaped unmarked until cmd.Wait() returns so cancellation can still
		// terminate a live process instead of hanging indefinitely on <-waitDone.
		err := cmd.Wait()
		reaped.MarkReaped()
		//Why: Detach and close only this waiter's ownedPin and clear both
		// pinOwnedByWaiter and waitInFlight AFTER cmd.Wait() and MarkReaped()
		// complete (before signaling waitDone) so no concurrent Pin can disrupt an in-flight wait.
		reaped.closePinIfSame(ownedPin)
		reaped.mu.Lock()
		reaped.pinOwnedByWaiter = false
		reaped.waitInFlight = false
		reaped.mu.Unlock()
		waitDone <- err
	}()

	var waitErr error
	canceled := false
	if ctx == nil {
		waitErr = <-waitDone
	} else {
		select {
		case waitErr = <-waitDone:
		case <-ctx.Done():
			//Why: Prefer an already-completed process exit over concurrent ctx cancellation
			// so a command that exited naturally right at the deadline is not mislabeled timedOut.
			select {
			case waitErr = <-waitDone:
			default:
				canceled = true
				var unsafeKillErr error
				if cmd != nil {
					//Why: DoIfNotReaped gates raw -pid signaling strictly on !reaped. If
					// WaitBeforeReap failed on a platform without race-free post-reap
					// os.Process.Kill (e.g. Darwin/BSD/Solaris), prefer an open pidfd pin
					// when group signaling fails, and never fall back to raw kill(pid)
					// that could hit a recycled PID.
					if !reaped.DoIfNotReaped(func() {
						if err := KillProcessGroup(cmd, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.EINVAL) {
							if safePostReapKill && cmd.Process != nil {
								if ferr := processKillFallbackFn(cmd); ferr != nil && !errors.Is(ferr, os.ErrProcessDone) {
									unsafeKillErr = errors.Join(err, ferr)
								}
							} else if pinErr := ownedPin.Signal(syscall.SIGKILL); pinErr != nil {
								unsafeKillErr = errors.Join(err, pinErr)
							}
						}
					}) && !leaderExited.Load() && cmd.Process != nil {
						if safePostReapKill {
							if ferr := processKillFallbackFn(cmd); ferr != nil && !errors.Is(ferr, os.ErrProcessDone) {
								unsafeKillErr = ferr
							}
						} else if pinErr := ownedPin.Signal(syscall.SIGKILL); pinErr != nil {
							unsafeKillErr = pinErr
						}
					}
				}
				if onCancel != nil {
					onCancel()
				}
				if unsafeKillErr != nil && !leaderExited.Load() {
					//Why: On platforms without WaitBeforeReap, safePostReapKill, or an
					// active pidfd pin, group signaling failed and raw kill(pid) is unsafe.
					// Bound waitDone so cancellation returns a clear error instead of
					// hanging indefinitely.
					bound := cmd.WaitDelay
					if bound <= 0 {
						bound = defaultCmdWaitDelay
					}
					timer := time.NewTimer(bound)
					select {
					case waitErr = <-waitDone:
						timer.Stop()
					case <-timer.C:
						//Why: WaitWithContext is returning early without waiting for waitDone.
						// All ownedPin.Signal attempts have finished, so detach/close ownedPin
						// and clear pinOwnedByWaiter now to prevent leaking the pidfd if
						// cmd.Wait() stays blocked. Deliberately keep waitInFlight=true so
						// concurrent Pin/acquirePinForWait stay fail-closed until the waiter
						// goroutine's cmd.Wait() actually returns and calls MarkReaped().
						reaped.closePinIfSame(ownedPin)
						reaped.mu.Lock()
						reaped.pinOwnedByWaiter = false
						reaped.mu.Unlock()
						waitErr = fmt.Errorf("procutil: process group kill failed without safe leader fallback: %w", unsafeKillErr)
					}
				} else {
					waitErr = <-waitDone
				}
			}
		}
	}

	if ctx == nil {
		return waitErr, false
	}
	//Why: Only report timedOut when the ctx.Done() branch actually fired with
	// DeadlineExceeded and the command failed (excluding exec.ErrWaitDelay when
	// the leader already exited 0, so callers like clone_repo do not delete a
	// succeeded repository on a lingering stdio pipe drain).
	exitCode := ExtractExitCode(cmd, waitErr)
	timedOut := canceled && errors.Is(ctx.Err(), context.DeadlineExceeded) &&
		waitErr != nil && (!errors.Is(waitErr, exec.ErrWaitDelay) || exitCode != 0)
	return waitErr, timedOut
}

// KillProcessGroupOrProcess signals cmd's managed process group and, if that
// fails (for example ESRCH when the child changed PGID or was not placed in its
// own process group), falls back to cmd.Process.Kill while the caller's guard
// still guarantees the leader PID cannot have been recycled.
func KillProcessGroupOrProcess(cmd *exec.Cmd, sig syscall.Signal) {
	KillProcessGroupOrProcessGuarded(cmd, sig, true)
}

// KillProcessGroupOrProcessGuarded signals cmd's managed process group and, only when
// allowProcessFallback is true, falls back to cmd.Process.Kill/Signal if group signaling
// fails (excluding EINVAL).
// Why: On platforms where WaitBeforeReap fails and OSProcessKillSafeAfterReap() is false,
// callers leave ReapGuard unmarked until cmd.Wait() returns; an unconditional positive-PID
// fallback on ESRCH would defeat the caller's post-reap safety guard and could signal a
// recycled PID.
func KillProcessGroupOrProcessGuarded(cmd *exec.Cmd, sig syscall.Signal, allowProcessFallback bool) {
	//Why: Preserve KillProcessGroup's fail-closed sig<=0 invariant so passing
	// an invalid/probe signal (e.g. 0) never falls through to cmd.Process.Kill().
	if cmd == nil || sig <= 0 {
		return
	}
	if err := KillProcessGroup(cmd, sig); err != nil && !errors.Is(err, syscall.EINVAL) && allowProcessFallback && cmd.Process != nil {
		if sig == syscall.SIGKILL {
			_ = processKillFallbackFn(cmd)
		} else {
			_ = cmd.Process.Signal(sig)
		}
	}
}

// RunWithContext configures cmd with ConfigureManagedProcessGroup, starts it, and
// waits via WaitWithContext so cancellation/timeout tears down the full process group.
func RunWithContext(ctx context.Context, cmd *exec.Cmd) error {
	if cmd == nil {
		return errors.New("procutil: nil command")
	}
	if ctx != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	waitErr, _ := WaitWithContext(ctx, cmd, nil, nil)
	return waitErr
}

// OutputWithContext runs cmd like (*exec.Cmd).Output while ensuring cancellation or
// timeout tears down the entire process group via ConfigureManagedProcessGroup and
// WaitWithContext.
func OutputWithContext(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	if cmd == nil {
		return nil, errors.New("procutil: nil command")
	}
	if cmd.Stdout != nil {
		return nil, errors.New("exec: Stdout already set")
	}
	//Why: Use a mutex-protected buffer for stdout/stderr snapshots so even if
	// WaitWithContext returns via the bounded fallback path while cmd.Wait() is
	// still draining pipes, reading the snapshot never races under -race.
	stdout := &lockedBuffer{}
	cmd.Stdout = stdout
	captureStderr := cmd.Stderr == nil
	stderr := &lockedPrefixSuffixSaver{inner: prefixSuffixSaver{N: defaultOutputStderrCap}}
	if captureStderr {
		cmd.Stderr = stderr
	}
	err := RunWithContext(ctx, cmd)
	if err != nil && captureStderr {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitErr.Stderr = stderr.Bytes()
		}
	}
	return stdout.Bytes(), err
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}

type lockedPrefixSuffixSaver struct {
	mu    sync.Mutex
	inner prefixSuffixSaver
}

func (s *lockedPrefixSuffixSaver) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inner.Write(p)
}

func (s *lockedPrefixSuffixSaver) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.inner.Bytes())
}

// prefixSuffixSaver is an io.Writer that retains the first N bytes and the last
// N bytes written to it, matching os/exec.Cmd.Output's bounded stderr capture.
type prefixSuffixSaver struct {
	N         int
	prefix    []byte
	suffix    []byte
	suffixOff int
	skipped   int64
}

func (w *prefixSuffixSaver) Write(p []byte) (int, error) {
	lenp := len(p)
	p = w.fill(&w.prefix, p)
	if overage := len(p) - w.N; overage > 0 {
		p = p[overage:]
		w.skipped += int64(overage)
	}
	p = w.fill(&w.suffix, p)
	for len(p) > 0 {
		n := copy(w.suffix[w.suffixOff:], p)
		p = p[n:]
		w.skipped += int64(n)
		w.suffixOff += n
		if w.suffixOff == len(w.suffix) {
			w.suffixOff = 0
		}
	}
	return lenp, nil
}

func (w *prefixSuffixSaver) fill(dst *[]byte, p []byte) []byte {
	if remain := w.N - len(*dst); remain > 0 {
		add := min(len(p), remain)
		*dst = append(*dst, p[:add]...)
		p = p[add:]
	}
	return p
}

func (w *prefixSuffixSaver) Bytes() []byte {
	if w.suffix == nil {
		return w.prefix
	}
	if w.skipped == 0 {
		return append(w.prefix, w.suffix...)
	}
	var buf bytes.Buffer
	buf.Grow(len(w.prefix) + len(w.suffix) + 50)
	buf.Write(w.prefix)
	buf.WriteString("\n... omitting ")
	buf.WriteString(strconv.FormatInt(w.skipped, 10))
	buf.WriteString(" bytes ...\n")
	buf.Write(w.suffix[w.suffixOff:])
	buf.Write(w.suffix[:w.suffixOff])
	return buf.Bytes()
}
