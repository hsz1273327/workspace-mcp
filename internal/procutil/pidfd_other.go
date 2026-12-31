//go:build !linux

package procutil

import (
	"os"
	"os/exec"
	"runtime"
	"syscall"
)

// linuxPidfdUsable always returns false on non-Linux platforms.
func linuxPidfdUsable() bool { return false }

// processHasKernelHandle returns true on Windows (where os.Process always holds
// a kernel process HANDLE) and false on other non-Linux platforms.
func processHasKernelHandle(cmd *exec.Cmd) bool {
	return runtime.GOOS == "windows" && cmd != nil && cmd.Process != nil
}

// ProcessGroupPin is a no-op placeholder on non-Linux platforms where pidfd_open
// is unavailable.
type ProcessGroupPin struct{}

// PinProcessGroup returns nil on non-Linux platforms.
func PinProcessGroup(_ *exec.Cmd) *ProcessGroupPin { return nil }

// MatchesCmd always returns false on non-Linux platforms.
func (p *ProcessGroupPin) MatchesCmd(_ *exec.Cmd) bool { return false }

// Pinned always returns false on non-Linux platforms.
func (p *ProcessGroupPin) Pinned() bool { return false }

// Signal always returns os.ErrProcessDone on non-Linux platforms.
func (p *ProcessGroupPin) Signal(_ syscall.Signal) error { return os.ErrProcessDone }

// Close is a no-op on non-Linux platforms.
func (p *ProcessGroupPin) Close() {}
