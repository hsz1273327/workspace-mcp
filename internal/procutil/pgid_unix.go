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
// default WaitDelay when unset, and upgrades any existing cmd.Cancel hook to
// terminate the whole process group.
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
	//Why: Only override cmd.Cancel when non-nil to preserve explicit opt-out semantics.
	// Returning os.ErrProcessDone when SIGKILL succeeds or the process is already gone
	// prevents os/exec watchCtx from overwriting a natural exit with ctx.Err() when the
	// leader exited cleanly while a child still held the PGID, while propagating real
	// kernel errors such as EPERM.
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			err := KillProcessGroup(cmd, syscall.SIGKILL)
			if err == nil || errors.Is(err, syscall.ESRCH) || errors.Is(err, os.ErrProcessDone) {
				return os.ErrProcessDone
			}
			return err
		}
	}
}

// KillProcessGroup sends sig to cmd's process group (-pid), falling back to the
// leader PID if the group signal fails. Rejects non-positive signals fail-closed.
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
	fallbackErr := syscall.Kill(pid, sig)
	if fallbackErr == nil {
		return nil
	}
	if errors.Is(err, syscall.ESRCH) && errors.Is(fallbackErr, syscall.ESRCH) {
		return os.ErrProcessDone
	}
	if !errors.Is(err, syscall.ESRCH) {
		return err
	}
	return fallbackErr
}
