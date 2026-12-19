//go:build linux

package procutil

import (
	"os/exec"
	"sync"

	"golang.org/x/sys/unix"
)

// ProcessGroupPin holds a Linux pidfd referencing a started command leader so
// the kernel cannot recycle its numeric PID/PGID while callers coordinate
// process-group signaling with cmd.Wait(). Close must be called only after
// cmd.Wait() returns and all concurrent signaling paths have finished.
type ProcessGroupPin struct {
	once sync.Once
	fd   int
}

// PinProcessGroup opens a pidfd for cmd.Process on Linux (returning nil if cmd
// is unstarted or pidfd_open is unsupported in the current kernel/sandbox).
func PinProcessGroup(cmd *exec.Cmd) *ProcessGroupPin {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return nil
	}
	fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		return nil
	}
	return &ProcessGroupPin{fd: fd}
}

// Close releases the pinned pidfd idempotently.
func (p *ProcessGroupPin) Close() {
	if p == nil {
		return
	}
	p.once.Do(func() {
		_ = unix.Close(p.fd)
	})
}
