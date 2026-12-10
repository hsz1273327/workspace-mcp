//go:build !unix

package subagent

import "os/exec"

func configureCmdGroup(_ *exec.Cmd) {}

func killCmdGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Kill()
}
