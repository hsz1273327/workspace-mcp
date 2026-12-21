//go:build linux

package procutil

import (
	"os"
	"os/exec"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// pidfdOpenFn allows tests to simulate EPERM/ENOSYS when pidfd_open is blocked.
var pidfdOpenFn = unix.PidfdOpen

var (
	linuxPidfdProbeOnce sync.Once
	linuxPidfdSupported bool
)

// linuxPidfdUsable probes pidfd_open(getpid(), 0) once and caches whether the
// running Linux kernel/sandbox permits pidfd-backed process handles.
// Why: Go's os.Process.Kill() is only guaranteed free of post-reap PID-reuse
// races on Linux when pidfd_open is usable (kernel >= 5.4 and not blocked by seccomp).
func linuxPidfdUsable() bool {
	linuxPidfdProbeOnce.Do(func() {
		fd, err := pidfdOpenFn(os.Getpid(), 0)
		if err == nil {
			_ = unix.Close(fd)
			linuxPidfdSupported = true
		}
	})
	return linuxPidfdSupported
}

// ProcessGroupPin holds a Linux pidfd referencing a started command leader for
// lifecycle tracking. Note that a pidfd does NOT prevent the kernel from recycling
// the numeric PID/PGID after cmd.Wait() reaps the child, so callers must never
// rely on ProcessGroupPin to justify post-reap numeric PID/PGID signaling (see
// ReapGuard.DoIfNotReaped). Close must be called only after cmd.Wait() returns.
type ProcessGroupPin struct {
	once   sync.Once
	closed atomic.Bool
	fd     int
}

// PinProcessGroup opens a pidfd for cmd.Process on Linux (returning nil if cmd
// is unstarted or pidfd_open is unsupported/blocked in the current kernel/sandbox).
func PinProcessGroup(cmd *exec.Cmd) *ProcessGroupPin {
	//Why: Refuse to pin after cmd.Wait() has populated cmd.ProcessState; opening
	// a pidfd on an already-reaped numeric PID could pin a recycled unrelated process.
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 || cmd.ProcessState != nil {
		return nil
	}
	fd, err := pidfdOpenFn(cmd.Process.Pid, 0)
	if err != nil {
		return nil
	}
	return &ProcessGroupPin{fd: fd}
}

// Pinned reports whether this handle holds an open pidfd for the started leader
// (for lifecycle tracking only; it does not authorize post-reap numeric signaling).
func (p *ProcessGroupPin) Pinned() bool {
	return p != nil && !p.closed.Load()
}

// Close releases the pinned pidfd idempotently.
func (p *ProcessGroupPin) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		p.closed.Store(true)
		_ = unix.Close(p.fd)
	})
}
