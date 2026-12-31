//go:build linux

package procutil

import (
	"context"
	"errors"
	"fmt"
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

	// Exercise a real late bounded-fallback waiter race on a reused ReapGuard:
	// hold cmd1's waiter in waitBeforeReapInWaitFn while cmd1 returns via bounded
	// fallback, then reuse the same guard for cmd2 and release cmd1's waiter.
	origWait := waitBeforeReapInWaitFn
	origSafe := processKillSafeAfterReapInWaitFn
	origPin := pinProcessGroupInWaitFn
	defer func() {
		waitBeforeReapInWaitFn = origWait
		processKillSafeAfterReapInWaitFn = origSafe
		pinProcessGroupInWaitFn = origPin
	}()

	releaseOldWaiter := make(chan struct{})
	oldWaiterEntered := make(chan struct{})
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool {
		close(oldWaiterEntered)
		<-releaseOldWaiter
		return false
	}
	processKillSafeAfterReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }

	// Deliberately omit ConfigureManagedProcessGroup so KillProcessGroup fails
	// with ESRCH and triggers bounded fallback while the waiter goroutine is held.
	cmd1 := exec.Command("sleep", "30")
	cmd1.WaitDelay = 80 * time.Millisecond
	if err := cmd1.Start(); err != nil {
		t.Fatalf("cmd1.Start: %v", err)
	}
	t.Cleanup(func() { _ = cmd1.Process.Kill() })

	ctx1, cancel1 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel1()
	err1, timedOut1 := WaitWithContext(ctx1, cmd1, reaped, nil)
	if !timedOut1 || err1 == nil {
		t.Fatalf("expected bounded fallback error for cmd1, got (err=%v, timedOut=%v)", err1, timedOut1)
	}
	<-oldWaiterEntered

	// Reuse the same ReapGuard for cmd2 before cmd1's late waiter exits.
	cmd2 := exec.Command("sleep", "5")
	if err := cmd2.Start(); err != nil {
		t.Fatalf("cmd2.Start: %v", err)
	}
	defer func() {
		reaped.ClosePin()
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()
	if !reaped.Pin(cmd2) {
		t.Fatalf("expected reaped.Pin(cmd2) to succeed")
	}
	// Kill cmd1 and let its late waiter finish and run markReapedIfGen + closePinIfSame.
	_ = cmd1.Process.Kill()
	close(releaseOldWaiter)
	procPath := fmt.Sprintf("/proc/%d", cmd1.Process.Pid)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(procPath); errors.Is(err, os.ErrNotExist) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)

	if reaped.IsReaped() {
		t.Fatalf("late bounded-fallback waiter poisoned reaped flag for newer cmd2")
	}
	reaped.mu.Lock()
	currentPin := reaped.pin
	reaped.mu.Unlock()
	if currentPin == nil || !currentPin.MatchesCmd(cmd2) {
		t.Fatalf("late bounded-fallback waiter unexpectedly detached newer cmd2 pin")
	}
}

func TestWaitWithContextDetachesMismatchedPinWhenReplacementPinFails(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmdOld := exec.Command("sleep", "5")
	if err := cmdOld.Start(); err != nil {
		t.Fatalf("cmdOld.Start: %v", err)
	}
	defer func() {
		_ = cmdOld.Process.Kill()
		_ = cmdOld.Wait()
	}()
	guard := &ReapGuard{}
	if !guard.Pin(cmdOld) {
		t.Fatalf("expected guard.Pin(cmdOld) to succeed")
	}
	guard.mu.Lock()
	oldPin := guard.pin
	guard.mu.Unlock()

	origPin := pinProcessGroupInWaitFn
	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }
	defer func() { pinProcessGroupInWaitFn = origPin }()

	cmdNew := exec.Command("true")
	ConfigureManagedProcessGroup(cmdNew)
	if err := cmdNew.Start(); err != nil {
		t.Fatalf("cmdNew.Start: %v", err)
	}
	if err, _ := WaitWithContext(context.Background(), cmdNew, guard, nil); err != nil {
		t.Fatalf("WaitWithContext(cmdNew): %v", err)
	}
	if oldPin.Pinned() || guard.Pinned() {
		t.Fatalf("expected mismatched old pin to be detached and closed when replacement pin returned nil")
	}
}

func TestProcessGroupPinMatchesCmdRejectsDifferentProcessWithSamePID(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("sleep", "5")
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
	defer pin.Close()
	if !pin.MatchesCmd(cmd) {
		t.Fatalf("expected pin to match its own started cmd")
	}
	// Simulate PID reuse with a distinct *os.Process instance carrying the same numeric PID.
	recycled := &exec.Cmd{Process: &os.Process{Pid: cmd.Process.Pid}}
	if pin.MatchesCmd(recycled) {
		t.Fatalf("MatchesCmd must reject a distinct *os.Process even when numeric PID matches")
	}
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
