//go:build unix

package task

import (
	"os/exec"
	"syscall"
	"time"
)

const defaultCmdWaitDelay = 2 * time.Second

func configureProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	//Why: os/exec blocks cmd.Wait until stdout/stderr pipe-copy goroutines hit EOF; setting
	// a bounded WaitDelay ensures descendants that escape PGID (setsid/setpgid) cannot hang
	// timeout/kill paths and hold concurrency slots indefinitely.
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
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
