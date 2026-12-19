//go:build unix

package procutil

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// ConfigureProcessGroup places cmd in its own process group, applies a bounded
// default WaitDelay when unset, and wraps any existing cmd.Cancel hook so that
// natural leader exit races return os.ErrProcessDone without raw PID signaling.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
	//Why: os/exec blocks cmd.Wait until stdout/stderr pipe-copy goroutines hit EOF; setting
	// a bounded default WaitDelay prevents descendants that escape PGID (setsid/setpgid)
	// from hanging cancellation/timeout paths while preserving explicit non-zero values.
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
	//Why: Only wrap cmd.Cancel when non-nil to preserve explicit opt-out semantics.
	// Delegating to origCancel (cmd.Process.Kill) keeps cancellation synchronized with
	// os.Process's internal sigMu/pidfd state so watchCtx can never signal a recycled
	// PID/PGID after Process.Wait reaps the leader; full PGID teardown is performed by
	// callers under ReapGuard via KillProcessGroup. Mapping nil/ESRCH/ErrProcessDone to
	// os.ErrProcessDone prevents watchCtx from clobbering a natural exit with ctx.Err().
	if cmd.Cancel != nil {
		origCancel := cmd.Cancel
		cmd.Cancel = func() error {
			err := origCancel()
			if err == nil || errors.Is(err, syscall.ESRCH) || errors.Is(err, os.ErrProcessDone) {
				return os.ErrProcessDone
			}
			return err
		}
	}
}

// KillProcessGroup sends sig strictly to cmd's process group (-pid) without a
// positive-PID fallback so a reaped leader PID cannot be signaled if recycled.
// Rejects non-positive signals fail-closed.
func KillProcessGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if sig <= 0 {
		return fmt.Errorf("procutil: invalid signal %d: must be positive", sig)
	}
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return os.ErrProcessDone
	}
	pid := cmd.Process.Pid
	err := syscall.Kill(-pid, sig)
	if err == nil {
		return nil
	}
	if errors.Is(err, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	return err
}
