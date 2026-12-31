//go:build linux

package procutil

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestWaitBeforeReapRejectsAlreadyReapedWithoutCallingWaitid(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("cmd.Run: %v", err)
	}
	if cmd.ProcessState == nil {
		t.Fatalf("expected non-nil ProcessState after Run")
	}

	orig := waitidFn
	called := false
	waitidFn = func(idType int, id int, info *unix.Siginfo, options int, rusage *unix.Rusage) error {
		called = true
		return orig(idType, id, info, options, rusage)
	}
	defer func() { waitidFn = orig }()

	if WaitBeforeReap(cmd) {
		t.Fatalf("WaitBeforeReap returned true for already-reaped command")
	}
	if called {
		t.Fatalf("WaitBeforeReap invoked waitid despite cmd.ProcessState != nil")
	}
}

func TestWaitWithContextClosesOwnedPinBeforeReturningAndPreservesNewerPin(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("true")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	reaped := &ReapGuard{}
	reaped.Pin(cmd)
	reaped.mu.Lock()
	installedPin := reaped.pin
	reaped.mu.Unlock()
	if installedPin == nil || !installedPin.Pinned() {
		t.Fatalf("expected active pidfd pin before WaitWithContext")
	}
	if err, _ := WaitWithContext(context.Background(), cmd, reaped, nil); err != nil {
		t.Fatalf("WaitWithContext: %v", err)
	}
	reaped.mu.Lock()
	remainingPin := reaped.pin
	reaped.mu.Unlock()
	if remainingPin != nil || installedPin.Pinned() {
		t.Fatalf("expected owned pin detached and closed before WaitWithContext returned")
	}

	// Verify closePinIfSame never detaches/closes a newer pin installed on the reused guard.
	cmd2 := exec.Command("sleep", "2")
	if err := cmd2.Start(); err != nil {
		t.Fatalf("cmd2.Start: %v", err)
	}
	defer func() {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()
	reaped.Pin(cmd2)
	reaped.closePinIfSame(installedPin)
	reaped.mu.Lock()
	currentPin := reaped.pin
	reaped.mu.Unlock()
	if currentPin == nil || !currentPin.MatchesCmd(cmd2) {
		t.Fatalf("stale closePinIfSame unexpectedly detached newer command's pin")
	}
	reaped.ClosePin()
}

func TestProcessGroupPinConcurrentSignalAndCloseRace(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("sleep", "2")
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	pin := PinProcessGroup(cmd)
	if pin == nil {
		t.Skip("pidfd_open unavailable")
	}
	// Positive harmless signal must succeed before Close() (exercises mutex + pidfd_send_signal).
	if err := pin.Signal(syscall.SIGCONT); err != nil {
		t.Fatalf("expected SIGCONT to succeed before Close, got %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = pin.Signal(syscall.SIGCONT)
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		pin.Close()
	}()
	wg.Wait()
	if err := pin.Signal(syscall.SIGCONT); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("expected os.ErrProcessDone after Close(), got %v", err)
	}
}

func TestOutputWithContextBoundedFallbackUnderRace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	cmd := exec.Command("sh", "-c", "echo hello; sleep 2")
	_, _ = OutputWithContext(ctx, cmd)
}
