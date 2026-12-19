package procutil

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

const defaultCmdWaitDelay = 2 * time.Second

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
	if reaped == nil {
		reaped = &ReapGuard{}
	}
	waitDone := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		reaped.MarkReaped()
		waitDone <- err
	}()

	if ctx == nil {
		return <-waitDone, false
	}
	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitDone:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		if cmd != nil {
			reaped.DoIfNotReaped(func() {
				_ = KillProcessGroup(cmd, syscall.SIGKILL)
			})
		}
		if onCancel != nil {
			onCancel()
		}
		waitErr = <-waitDone
	}
	if waitErr != nil && ctx.Err() != nil && !timedOut {
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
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
	var stderr bytes.Buffer
	if captureStderr {
		cmd.Stderr = &stderr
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
