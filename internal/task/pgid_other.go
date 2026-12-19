//go:build !unix

package task

import (
	"os/exec"
	"time"
)

const defaultCmdWaitDelay = 2 * time.Second

func configureProcessGroup(cmd *exec.Cmd) {
	if cmd != nil && cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultCmdWaitDelay
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
