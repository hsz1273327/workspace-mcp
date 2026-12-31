//go:build darwin || dragonfly || freebsd || openbsd || netbsd

package procutil

import (
	"errors"
	"os/exec"

	"golang.org/x/sys/unix"
)

// kqueueFn is a test hook around unix.Kqueue.
var kqueueFn = unix.Kqueue

// WaitBeforeReap blocks until cmd's leader process exits WITHOUT reaping it via
// kqueue(EVFILT_PROC, NOTE_EXIT). Returning true guarantees the leader is still
// an un-reaped zombie whose PID/PGID cannot be recycled until cmd.Wait() runs,
// allowing callers to mark ReapGuard strictly before kernel reap.
func WaitBeforeReap(cmd *exec.Cmd) bool {
	//Why: Reject already-reaped commands (ProcessState != nil) so EVFILT_PROC
	// cannot attach to an unrelated recycled process.
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || cmd.ProcessState != nil {
		return false
	}
	kq, err := kqueueFn()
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
		n, err := unix.Kevent(kq, changes, events, nil)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		//Why: Treat ESRCH and any non-EINTR error as failure rather than success
		// because ESRCH can indicate the leader was already reaped, breaking the
		// un-reaped zombie guarantee.
		if err != nil {
			return false
		}
		//Why: Kevent can report registration failures via EV_ERROR in events[0]
		// with err == nil; require a single EVFILT_PROC NOTE_EXIT event without EV_ERROR.
		return isBSDExitEvent(n, events[0])
	}
}

func isBSDExitEvent(n int, ev unix.Kevent_t) bool {
	return n == 1 &&
		ev.Filter == unix.EVFILT_PROC &&
		ev.Flags&unix.EV_ERROR == 0 &&
		ev.Fflags&unix.NOTE_EXIT != 0
}
