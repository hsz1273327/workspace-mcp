//go:build linux

package procutil

import (
	"os/exec"
	"sync"
	"syscall"
	"testing"
)

func TestWaitBeforeReapRejectsAlreadyReaped(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("cmd.Run: %v", err)
	}
	if WaitBeforeReap(cmd) {
		t.Fatalf("WaitBeforeReap must return false for already-reaped command")
	}
}

func TestProcessGroupPinConcurrentSignalAndCloseRace(t *testing.T) {
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	pin := PinProcessGroup(cmd)
	if pin == nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Skip("pidfd_open unavailable in this environment")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = pin.Signal(syscall.SIGKILL)
		}
	}()
	go func() {
		defer wg.Done()
		pin.Close()
	}()
	wg.Wait()
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}
