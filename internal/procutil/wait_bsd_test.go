//go:build darwin || dragonfly || freebsd || openbsd || netbsd

package procutil

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestIsBSDExitEvent(t *testing.T) {
	valid := unix.Kevent_t{Filter: unix.EVFILT_PROC, Fflags: unix.NOTE_EXIT}
	if !isBSDExitEvent(1, valid) {
		t.Fatal("expected valid EVFILT_PROC NOTE_EXIT event to return true")
	}
	if isBSDExitEvent(0, valid) {
		t.Fatal("expected n=0 to return false")
	}
	withErr := unix.Kevent_t{Filter: unix.EVFILT_PROC, Flags: unix.EV_ERROR, Fflags: unix.NOTE_EXIT}
	if isBSDExitEvent(1, withErr) {
		t.Fatal("expected EV_ERROR event to return false")
	}
	wrongFilter := unix.Kevent_t{Filter: unix.EVFILT_READ, Fflags: unix.NOTE_EXIT}
	if isBSDExitEvent(1, wrongFilter) {
		t.Fatal("expected non-EVFILT_PROC event to return false")
	}
	noExit := unix.Kevent_t{Filter: unix.EVFILT_PROC}
	if isBSDExitEvent(1, noExit) {
		t.Fatal("expected missing NOTE_EXIT flag to return false")
	}
}
