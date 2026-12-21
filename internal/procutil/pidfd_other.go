//go:build !linux

package procutil

import "os/exec"

// linuxPidfdUsable always returns false on non-Linux platforms.
func linuxPidfdUsable() bool { return false }

// ProcessGroupPin is a no-op placeholder on non-Linux platforms where pidfd_open
// is unavailable.
type ProcessGroupPin struct{}

// PinProcessGroup returns nil on non-Linux platforms.
func PinProcessGroup(_ *exec.Cmd) *ProcessGroupPin { return nil }

// Pinned always returns false on non-Linux platforms.
func (p *ProcessGroupPin) Pinned() bool { return false }

// Close is a no-op on non-Linux platforms.
func (p *ProcessGroupPin) Close() {}
