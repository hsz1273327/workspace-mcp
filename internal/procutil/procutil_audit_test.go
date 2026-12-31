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

func TestReapGuardStickyReapedAndSingleCommandFailClosed(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd1 := exec.Command("true")
	ConfigureManagedProcessGroup(cmd1)
	if err := cmd1.Start(); err != nil {
		t.Fatalf("cmd1.Start: %v", err)
	}
	reaped := &ReapGuard{}
	if !reaped.Pin(cmd1) {
		t.Fatalf("expected active pidfd pin for cmd1")
	}
	reaped.mu.Lock()
	pin1 := reaped.pin
	reaped.mu.Unlock()
	if err, _ := WaitWithContext(context.Background(), cmd1, reaped, nil); err != nil {
		t.Fatalf("WaitWithContext(cmd1): %v", err)
	}
	if !reaped.IsReaped() || pin1.Pinned() || reaped.Pinned() {
		t.Fatalf("expected reaped=true and pin1 closed after WaitWithContext")
	}

	// 1. Calling Pin on an already-reaped command or on an already-reaped guard
	// must fail closed and leave IsReaped() == true so stale Cancel closures never fire.
	if reaped.Pin(cmd1) {
		t.Fatalf("Pin must refuse an already-reaped command")
	}
	if !reaped.IsReaped() {
		t.Fatalf("Pin on already-reaped command cleared reaped flag")
	}
	staleCancelRan := false
	if reaped.DoIfNotReaped(func() { staleCancelRan = true }) || staleCancelRan {
		t.Fatalf("stale DoIfNotReaped closure ran after Pin on reaped command")
	}

	// 2. Attempting to reuse the reaped guard for a new live command cmd2 must
	// keep the old guard reaped (so stale cmd1 Cancel closures stay blocked),
	// while WaitWithContext isolates cmd2 onto a fresh local guard cleanly.
	cmd2 := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(cmd2)
	if err := cmd2.Start(); err != nil {
		t.Fatalf("cmd2.Start: %v", err)
	}
	defer func() {
		_ = cmd2.Process.Kill()
		_ = cmd2.Wait()
	}()
	if reaped.Pin(cmd2) {
		t.Fatalf("Pin must refuse reusing an already-reaped/bound ReapGuard for cmd2")
	}
	if !reaped.IsReaped() {
		t.Fatalf("Pin(cmd2) must not clear sticky reaped state on cmd1's guard")
	}
	if reaped.DoIfNotReaped(func() { staleCancelRan = true }) || staleCancelRan {
		t.Fatalf("stale cmd1 Cancel closure ran after Pin(cmd2) attempted reuse")
	}

	// 3. Passing an already-reaped command to WaitWithContext with an expired context
	// must never clear reaped or run raw -pid signaling.
	expiredCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _ = WaitWithContext(expiredCtx, cmd1, reaped, nil)
	if !reaped.IsReaped() {
		t.Fatalf("WaitWithContext on already-reaped command cleared reaped flag")
	}
}

func TestWaitWithContextIsolatesMismatchedLiveGuardWithoutTouchingOldPin(t *testing.T) {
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
	defer guard.ClosePin()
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
	// Mismatched guard must be isolated: cmdOld's pin remains intact and guard is not prematurely reaped.
	if !oldPin.Pinned() || !oldPin.MatchesCmd(cmdOld) {
		t.Fatalf("expected cmdOld's pin to remain intact when WaitWithContext isolated cmdNew")
	}
	if guard.IsReaped() {
		t.Fatalf("WaitWithContext(cmdNew) must not mark cmdOld's live guard as reaped")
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
