//go:build unix

package workspace

import (
	"os/exec"
	"syscall"
	"time"
)

const defaultWorkspaceWaitDelay = 2 * time.Second

func configureWorkspaceCmdGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	//Why: Isolate git helpers in their own process group with a bounded WaitDelay so
	// context cancellation kills descendants and cannot hang on inherited stdout/stderr pipes.
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultWorkspaceWaitDelay
	}
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			return nil
		}
	}
}
