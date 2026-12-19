package procutil

import (
	"errors"
	"os/exec"
	"sync"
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
