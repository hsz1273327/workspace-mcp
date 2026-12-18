//go:build unix

package subagent

import (
	"os/exec"
	"syscall"
	"time"
)

const defaultSubagentWaitDelay = 2 * time.Second

func configureCmdGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	//Why: Bound cmd.Wait pipe draining so a grandchild escaping the process group
	// (setsid/setpgid) while holding stdout/stderr open cannot hang subagent shutdown.
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultSubagentWaitDelay
	}
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			killCmdGroup(cmd)
			return nil
		}
	}
}

func killCmdGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}
