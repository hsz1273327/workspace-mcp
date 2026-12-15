//go:build unix

package task

import (
	"os/exec"
	"syscall"
)

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// When cmd was created with exec.CommandContext, override the default single-process
	// Cancel hook so context cancellation terminates the entire process group rather than
	// only the leader (preventing orphaned grandchildren when waitDone wins the select race).
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			killProcessGroup(cmd)
			return nil
		}
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
