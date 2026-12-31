//go:build linux

package procutil

import (
	"errors"
	"os/exec"

	"golang.org/x/sys/unix"
)

// waitidFn is a test hook around unix.Waitid.
var waitidFn = unix.Waitid

// WaitBeforeReap blocks until cmd's leader process exits WITHOUT reaping it via
// waitid(P_PID, pid, WEXITED|WNOWAIT). Returning true guarantees the leader is
// still an un-reaped zombie whose PID/PGID cannot be recycled until cmd.Wait()
// runs, allowing callers to mark ReapGuard strictly before kernel reap.
func WaitBeforeReap(cmd *exec.Cmd) bool {
	//Why: Reject already-reaped commands (ProcessState != nil) so waitid(P_PID)
	// cannot wait on an unrelated recycled child process.
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || cmd.ProcessState != nil {
		return false
	}
	var siginfo unix.Siginfo
	for {
		err := waitidFn(unix.P_PID, cmd.Process.Pid, &siginfo, unix.WEXITED|unix.WNOWAIT, nil)
		if err == nil {
			return true
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return false
	}
}
