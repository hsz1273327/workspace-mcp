//go:build !unix

package procutil

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

// ConfigureProcessGroup applies the default WaitDelay when unset on non-Unix platforms.
func ConfigureProcessGroup(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
}

// KillProcessGroup terminates cmd's process on non-Unix platforms.
func KillProcessGroup(cmd *exec.Cmd, sig syscall.Signal) error {
	if sig <= 0 {
		return fmt.Errorf("procutil: invalid signal %d: must be positive", sig)
	}
	if cmd == nil || cmd.Process == nil {
		return os.ErrProcessDone
	}
	if sig == syscall.SIGKILL {
		return cmd.Process.Kill()
	}
	return cmd.Process.Signal(sig)
}
