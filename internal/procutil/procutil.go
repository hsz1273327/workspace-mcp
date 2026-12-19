package procutil

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
)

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
type ReapGuard struct {
	mu     sync.Mutex
	reaped bool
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
	if g.reaped {
		return false
	}
	fn()
	return true
}

// ConfigureManagedProcessGroup configures cmd's process group and WaitDelay like
// ConfigureProcessGroup, then clears cmd.Cancel so callers waiting via WaitWithContext
// or manual ReapGuard-protected KillProcessGroup own cancellation exclusively without
// racing against os/exec's internal watchCtx leader-only kill.
func ConfigureManagedProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	ConfigureProcessGroup(cmd)
	//Why: Clearing cmd.Cancel before cmd.Start disables os/exec's watchCtx leader-only
	// kill goroutine so WaitWithContext/watchBGTask is the sole cancellation owner and
	// tears down the entire process group (-pid) under ReapGuard before the leader reaps.
	cmd.Cancel = nil
}

// WaitWithContext waits for a started cmd while honoring ctx cancellation by killing
// the entire process group (-pid) under reaped (creating a local ReapGuard when nil).
// Callers should configure cmd with ConfigureManagedProcessGroup before Start so
// os/exec's watchCtx does not race ahead of full process-group teardown.
func WaitWithContext(ctx context.Context, cmd *exec.Cmd, reaped *ReapGuard, onCancel func()) (error, bool) {
	if cmd == nil {
		return errors.New("procutil: nil command"), false
	}
	//Why: Pin the leader PID via pidfd before spawning cmd.Wait() so the kernel
	// cannot recycle the PID/PGID between kernel reap and MarkReaped().
	pgPin := PinProcessGroup(cmd)
	defer pgPin.Close()
	if reaped == nil {
		reaped = &ReapGuard{}
	}
	waitDone := make(chan error, 1)
	go func() {
		//Why: Wait for leader exit without reaping first (waitid(WNOWAIT) on Linux,
		// kqueue(EVFILT_PROC, NOTE_EXIT) on Darwin/BSD) and mark ReapGuard before
		// cmd.Wait() reaps the zombie. This closes the post-reap/WaitDelay window
		// where raw syscall.Kill(-pid, SIGKILL) could otherwise race PID/PGID reuse.
		if WaitBeforeReap(cmd) {
			reaped.MarkReaped()
		}
		err := cmd.Wait()
		reaped.MarkReaped()
		waitDone <- err
	}()

	if ctx == nil {
		return <-waitDone, false
	}
	var waitErr error
	canceled := false
	select {
	case waitErr = <-waitDone:
	case <-ctx.Done():
		canceled = true
		if cmd != nil {
			if pgPin.Pinned() {
				//Why: On Linux with an active pidfd pin, the kernel prevents PID/PGID reuse
				// until pgPin.Close() runs after cmd.Wait() returns, so killing -pid remains
				// safe even during the WaitDelay window after leader exit.
				_ = KillProcessGroup(cmd, syscall.SIGKILL)
			} else {
				//Why: Without a pidfd pin, WaitBeforeReap marks ReapGuard strictly before
				// cmd.Wait() reaps the leader, so DoIfNotReaped prevents post-reap PGID signals.
				reaped.DoIfNotReaped(func() {
					_ = KillProcessGroup(cmd, syscall.SIGKILL)
				})
			}
		}
		if onCancel != nil {
			onCancel()
		}
		waitErr = <-waitDone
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
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	captureStderr := cmd.Stderr == nil
	stderr := &prefixSuffixSaver{N: defaultOutputStderrCap}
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
