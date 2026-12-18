//go:build unix

package runtime

import (
	"os/exec"
	"syscall"
	"time"
)

const defaultRuntimeWaitDelay = 2 * time.Second

// configureRuntimeCmdGroup puts runtime helper subprocesses in their own process
// group and bounds pipe draining with WaitDelay so escaped grandchildren holding
// stdout/stderr open cannot hang DevContainer lifecycle or file-read calls.
// Why: exec.CommandContext alone only kills the leader PID and waits indefinitely
// on inherited stdout/stderr pipes after cancellation.
func configureRuntimeCmdGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = defaultRuntimeWaitDelay
	}
	if cmd.Cancel != nil {
		cmd.Cancel = func() error {
			if cmd.Process != nil {
				if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
					_ = cmd.Process.Kill()
				}
			}
			return nil
		}
	}
}
