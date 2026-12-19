package procutil

import (
	"errors"
	"os/exec"
	"sync/atomic"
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

// ReapGuard tracks whether a child process has already been reaped on a serialized
// cancel/wait path so callers avoid sending signals after Wait() completes.
type ReapGuard struct {
	reaped atomic.Bool
}

// MarkReaped records that the associated process has been reaped.
func (g *ReapGuard) MarkReaped() {
	if g == nil {
		return
	}
	g.reaped.Store(true)
}

// IsReaped reports whether MarkReaped has been called.
func (g *ReapGuard) IsReaped() bool {
	if g == nil {
		return false
	}
	return g.reaped.Load()
}
