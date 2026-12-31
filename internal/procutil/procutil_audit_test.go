//go:build linux

package procutil

import (
	"context"
	"os/exec"
	"sync"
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

func TestWaitWithContextClosesPinBeforeReturning(t *testing.T) {
	cmd := exec.Command("true")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	reaped := &ReapGuard{}
	if err, _ := WaitWithContext(context.Background(), cmd, reaped, nil); err != nil {
		t.Fatalf("WaitWithContext: %v", err)
	}
	// Pin must already be closed/cleared synchronously before WaitWithContext returns.
	reaped.mu.Lock()
	remainingPin := reaped.pin
	reaped.mu.Unlock()
	if remainingPin != nil {
		t.Fatalf("expected ReapGuard pin to be detached before WaitWithContext returned")
	}
}

func TestProcessGroupPinConcurrentSignalAndCloseRace(t *testing.T) {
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
		t.Skip("pidfd not supported in this environment")
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = pin.Signal(0)
		}
	}()
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond)
		pin.Close()
	}()
	wg.Wait()
	if err := pin.Signal(0); err == nil {
		t.Fatalf("expected Signal(0) to return error after Close()")
	}
}

func TestOutputWithContextBoundedFallbackUnderRace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	cmd := exec.Command("sh", "-c", "echo hello; sleep 2")
	_, _ = OutputWithContext(ctx, cmd)
}
