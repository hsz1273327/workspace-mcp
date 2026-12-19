//go:build !unix

package runtime

import (
	"os/exec"
	"time"
)

const defaultRuntimeWaitDelay = 2 * time.Second

func configureRuntimeCmdGroup(cmd *exec.Cmd) {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultRuntimeWaitDelay
	}
}
