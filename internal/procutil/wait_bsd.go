//go:build darwin || dragonfly || freebsd || openbsd || netbsd

package procutil

import (
	"errors"
	"os/exec"

	"golang.org/x/sys/unix"
)

// WaitBeforeReap blocks until cmd's leader process exits WITHOUT reaping it via
// kqueue(EVFILT_PROC, NOTE_EXIT). Returning true guarantees the leader is still
// an un-reaped zombie whose PID/PGID cannot be recycled until cmd.Wait() runs,
// allowing callers to mark ReapGuard strictly before kernel reap.
func WaitBeforeReap(cmd *exec.Cmd) bool {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return false
	}
	kq, err := unix.Kqueue()
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(kq) }()

	//Why: unix.SetKevent populates Ident with the target-native integer width
	// (uint64 on 64-bit Darwin/BSD and uint32 on 32-bit BSD targets).
	var ev unix.Kevent_t
	unix.SetKevent(&ev, cmd.Process.Pid, unix.EVFILT_PROC, unix.EV_ADD|unix.EV_ONESHOT)
	ev.Fflags = unix.NOTE_EXIT
	changes := []unix.Kevent_t{ev}
	events := make([]unix.Kevent_t, 1)
	for {
		_, err := unix.Kevent(kq, changes, events, nil)
		if err == nil || errors.Is(err, unix.ESRCH) {
			return true
		}
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return false
	}
}
