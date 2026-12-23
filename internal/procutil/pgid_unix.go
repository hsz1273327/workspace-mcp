//go:build unix

package procutil

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// ConfigureProcessGroup ensures cmd runs as its own process-group leader
// (invariant: PGID == cmd.Process.Pid so KillProcessGroup signals -cmd.Process.Pid),
// applies a bounded default WaitDelay when unset, and replaces any non-nil
// cmd.Cancel hook with full process-group SIGKILL teardown (mapping
// nil/ESRCH/ErrProcessDone to os.ErrProcessDone so natural leader exit races
// are not clobbered by ctx.Err()).
func ConfigureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	//Why: Setsid already creates a new session and process group with PGID == PID;
	// combining Setsid and Setpgid fails with EPERM on Unix. Otherwise clear any
	// caller-supplied Pgid/Foreground so the child cannot join a different group
	// while KillProcessGroup signals -cmd.Process.Pid.
	if !cmd.SysProcAttr.Setsid {
		cmd.SysProcAttr.Pgid = 0
		cmd.SysProcAttr.Foreground = false
		cmd.SysProcAttr.Setpgid = true
	}
	//Why: os/exec blocks cmd.Wait until stdout/stderr pipe-copy goroutines hit EOF; setting
	// a bounded default WaitDelay prevents descendants that escape PGID (setsid/setpgid)
	// from hanging cancellation/timeout paths while preserving explicit non-zero values.
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
	//Why: Only wrap cmd.Cancel when non-nil to preserve explicit opt-out semantics.
	// Kill the entire process group (-pid) so direct exec.CommandContext users do not
	// leave same-PGID descendants alive. Mapping nil/ESRCH/ErrProcessDone to
	// os.ErrProcessDone prevents os/exec watchCtx from clobbering a natural leader exit
	// with ctx.Err() while descendants still hold the PGID. Real errors (e.g. EPERM) propagate.
	if cmd.Cancel != nil {
		//Why: Callers needing guaranteed post-reap PID-reuse protection must use
		// ConfigureManagedProcessGroup + WaitWithContext (os/exec writes ProcessState
		// concurrently with watchCtx calling Cancel, so Cancel cannot read ProcessState).
		cmd.Cancel = func() error {
			err := KillProcessGroup(cmd, syscall.SIGKILL)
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
