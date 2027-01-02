package procutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"reflect"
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

// ConfigureManagedProcessGroup configures cmd's process group and WaitDelay like
// ConfigureProcessGroup, then clears cmd.Cancel (and zeros WaitDelay when cmd
// was constructed with exec.CommandContext) so os/exec's internal watchCtx
// goroutine cannot issue an unguarded cmd.Process.Kill() outside ReapGuard.
//
// Precondition: callers should construct cmd with exec.Command (not
// exec.CommandContext) so cmd.ctx is nil and defaultCmdWaitDelay stays active
// for bounded stdio pipe draining while watchCtx remains completely disabled.
// cmdCtxFieldHasContext inspects a reflected exec.Cmd.ctx field and fails
// closed (returns true) if the field is missing or has an unexpected non-nilable
// concrete kind so future Go stdlib layout changes cannot silently re-arm watchCtx.
func cmdCtxFieldHasContext(ctxField reflect.Value) bool {
	if !ctxField.IsValid() {
		//Why: Fail closed if a future Go stdlib renames exec.Cmd.ctx so
		// ConfigureManagedProcessGroup never silently leaves watchCtx armed.
		return true
	}
	switch ctxField.Kind() {
	case reflect.Interface, reflect.Pointer:
		return !ctxField.IsNil()
	default:
		//Why: Fail closed if a future Go stdlib changes exec.Cmd.ctx from an
		// interface/pointer to a concrete wrapper struct.
		return true
	}
}

// cmdHasContext reports whether cmd carries an exec.CommandContext context
// (even if the caller pre-cleared cmd.Cancel) or a Cancel hook.
func cmdHasContext(cmd *exec.Cmd) bool {
	if cmd == nil {
		return false
	}
	if cmd.Cancel != nil {
		return true
	}
	return cmdCtxFieldHasContext(reflect.ValueOf(cmd).Elem().FieldByName("ctx"))
}

func ConfigureManagedProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	hasCtx := cmdHasContext(cmd)
	ConfigureProcessGroup(cmd)
	//Why: In Go's os/exec, cmd.Start() spawns watchCtx whenever cmd.ctx != nil
	// AND (cmd.Cancel != nil || cmd.WaitDelay != 0), even if the caller cleared
	// cmd.Cancel beforehand. Leaving WaitDelay non-zero on a CommandContext cmd
	// arms watchCtx to invoke raw cmd.Process.Kill() after WaitDelay, bypassing
	// ReapGuard and reintroducing the post-reap PID-reuse race on non-pidfd
	// platforms. Zeroing WaitDelay whenever cmd carries a context disables
	// watchCtx completely; plain exec.Command keeps WaitDelay for bounded pipe draining.
	cmd.Cancel = nil
	if hasCtx {
		cmd.WaitDelay = 0
	}
}

// WaitWithContext waits for a started cmd while honoring ctx cancellation by killing
// the entire process group (-pid) under reaped (creating a local ReapGuard when nil).
// Callers should configure cmd with ConfigureManagedProcessGroup before Start so
// os/exec's watchCtx does not race ahead of full process-group teardown.
// Returns (err, timedOut), where timedOut is true whenever ctx cancellation
// triggered teardown (whether ctx.Err() was DeadlineExceeded or Canceled).
// WaitWithContext takes ownership of calling cmd.Wait().
//
// Ownership on bounded-fallback early return: when group signaling fails on a
// platform without a safe leader fallback and WaitWithContext returns early
// after the bounded wait timer, the background goroutine running cmd.Wait()
// remains active and still owns cmd until it exits. Callers must not inspect
// cmd.ProcessState or reuse cmd while reaped.WaitInFlight() is true; wait on
// <-reaped.WaitDone() if post-return inspection is needed.
func WaitWithContext(ctx context.Context, cmd *exec.Cmd, reaped *ReapGuard, onCancel func()) (error, bool) {
	if cmd == nil {
		return errors.New("procutil: nil command"), false
	}
	reaped, ownedPin, safePostReapKill, err := acquireForWait(cmd, reaped)
	if err != nil {
		return err, false
	}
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
		waitRes := cmd.Wait()
		//Why: Atomically detach ownedPin and transition to terminal reapStateReaped
		// BEFORE signaling waitDone so callers observe terminal state immediately.
		reaped.finishWait(ownedPin)
		waitDone <- waitRes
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
				//Why: DoIfNotReaped gates raw -pid signaling strictly on !reaped. If
				// WaitBeforeReap failed on a platform without race-free post-reap
				// os.Process.Kill (e.g. Darwin/BSD/Solaris), prefer an open pidfd pin
				// when group signaling fails, and never fall back to raw kill(pid)
				// that could hit a recycled PID.
				if !reaped.DoIfNotReaped(func() {
					if kerr := KillProcessGroup(cmd, syscall.SIGKILL); kerr != nil && !errors.Is(kerr, syscall.EINVAL) {
						if safePostReapKill && cmd.Process != nil {
							if ferr := processKillFallbackFn(cmd); ferr != nil && !errors.Is(ferr, os.ErrProcessDone) {
								unsafeKillErr = errors.Join(kerr, ferr)
							}
						} else if ownedPin.Pinned() {
							if pinErr := ownedPin.Signal(syscall.SIGKILL); pinErr != nil && !errors.Is(pinErr, os.ErrProcessDone) {
								unsafeKillErr = errors.Join(kerr, pinErr)
							}
						} else {
							unsafeKillErr = kerr
						}
					}
				}) && !leaderExited.Load() && cmd.Process != nil {
					if safePostReapKill {
						if ferr := processKillFallbackFn(cmd); ferr != nil && !errors.Is(ferr, os.ErrProcessDone) {
							unsafeKillErr = ferr
						}
					} else if ownedPin.Pinned() {
						if pinErr := ownedPin.Signal(syscall.SIGKILL); pinErr != nil && !errors.Is(pinErr, os.ErrProcessDone) {
							unsafeKillErr = pinErr
						}
					} else {
						unsafeKillErr = os.ErrProcessDone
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
						// now to prevent leaking the pidfd if cmd.Wait() stays blocked while
						// keeping the guard in a waiter-in-flight state until finishWait runs.
						reaped.detachPinForFallback(ownedPin)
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
// Callers must not inspect cmd.ProcessState or reuse cmd if RunWithContext returns
// a bounded-fallback kill error (use WaitWithContext with a ReapGuard to observe WaitDone).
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
// WaitWithContext. Callers must not inspect cmd.ProcessState or reuse cmd if
// OutputWithContext returns a bounded-fallback kill error.
func OutputWithContext(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	if cmd == nil {
		return nil, errors.New("procutil: nil command")
	}
	if cmd.Stdout != nil {
		return nil, errors.New("exec: Stdout already set")
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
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

func (w *lockedPrefixSuffixSaver) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.inner.Write(p)
}

func (w *lockedPrefixSuffixSaver) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Clone(w.inner.Bytes())
}

// prefixSuffixSaver is an io.Writer that retains the first N bytes and the last
// N bytes written to it, matching os/exec.Cmd.Output's bounded stderr capture.
// Provenance: mirrors unexported Go 1.25 os/exec.prefixSuffixSaver (stdlib does
// not export an equivalent bounded prefix/suffix writer).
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
