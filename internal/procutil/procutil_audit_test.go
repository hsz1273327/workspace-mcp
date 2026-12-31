//go:build linux

package procutil

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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

	// Actually exercise WaitWithContext isolating live cmd2 from the reaped cmd1 guard.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	err2, timedOut2 := WaitWithContext(ctx2, cmd2, reaped, nil)
	if !timedOut2 || err2 == nil {
		t.Fatalf("expected isolated WaitWithContext(cmd2) to terminate on timeout, got (err=%v, timedOut=%v)", err2, timedOut2)
	}
	if !reaped.IsReaped() {
		t.Fatalf("isolated WaitWithContext(cmd2) unexpectedly cleared cmd1 guard's reaped flag")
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

func TestWaitWithContextTransfersSameCmdPinFromReapedGuardWithoutAliasing(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("true")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	guard := &ReapGuard{}
	if !guard.Pin(cmd) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("expected guard.Pin(cmd) to succeed")
	}
	guard.mu.Lock()
	origPin := guard.pin
	guard.mu.Unlock()
	guard.MarkReaped()

	origProbe := processKillSafeAfterReapInWaitFn
	probed := false
	processKillSafeAfterReapInWaitFn = func(_ *exec.Cmd) bool {
		probed = true
		return true
	}
	defer func() { processKillSafeAfterReapInWaitFn = origProbe }()

	if err, timedOut := WaitWithContext(context.Background(), cmd, guard, nil); err != nil || timedOut {
		t.Fatalf("WaitWithContext = (err=%v, timedOut=%v), want (nil, false)", err, timedOut)
	}
	if probed {
		t.Fatalf("WaitWithContext re-probed ProcessKillSafeAfterReap instead of transferring same-cmd pin")
	}
	if !guard.IsReaped() {
		t.Fatalf("expected caller guard to remain sticky reaped")
	}
	if guard.Pinned() || origPin.Pinned() {
		t.Fatalf("expected transferred pin detached from caller guard and closed after wait")
	}
}

func countProcSelfPidfdsForPID(t *testing.T, pid int) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("ReadDir /proc/self/fd: %v", err)
	}
	wantLine := "Pid:\t" + strconv.Itoa(pid)
	count := 0
	for _, entry := range entries {
		name := entry.Name()
		target, err := os.Readlink("/proc/self/fd/" + name)
		if err != nil || target != "anon_inode:[pidfd]" {
			continue
		}
		info, err := os.ReadFile("/proc/self/fdinfo/" + name)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(info), "\n") {
			if strings.TrimSpace(line) == wantLine {
				count++
				break
			}
		}
	}
	return count
}

func TestReapGuardConcurrentSameCmdPinNoLeakOrFalseSafePostReapKill(t *testing.T) {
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

	// Snapshot baseline /proc/self/fd pidfd count (Go's internal os.Process pidfd, if any).
	baseline := countProcSelfPidfdsForPID(t, cmd.Process.Pid)

	origHandle := processHasKernelHandleFn
	var aliasDetected atomic.Bool
	guard := &ReapGuard{}
	processHasKernelHandleFn = func(c *exec.Cmd) bool {
		// Any extra open pidfd for cmd.Process.Pid beyond baseline proves a sibling Pin leaked/aliased.
		if countProcSelfPidfdsForPID(t, c.Process.Pid) > baseline {
			aliasDetected.Store(true)
		}
		return false
	}
	defer func() { processHasKernelHandleFn = origHandle }()

	const workers = 8
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_ = guard.Pin(cmd)
			}
		}()
	}
	wg.Wait()

	if aliasDetected.Load() {
		t.Fatalf("concurrent Pin observed an extra sibling pidfd in /proc/self/fd during probe")
	}
	if guard.SafePostReapKill() {
		t.Fatalf("expected SafePostReapKill() == false when processHasKernelHandleFn returns false")
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got != baseline+1 {
		t.Fatalf("expected exactly baseline+1 (%d) pidfds while pinned, got %d (possible fd leak)", baseline+1, got)
	}
	guard.ClosePin()
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got != baseline {
		t.Fatalf("expected baseline (%d) pidfds after ClosePin, got %d (leaked pidfd)", baseline, got)
	}
}

func TestWaitWithContextConcurrentWithPinNoAliasingOrLeak(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	baseline := countProcSelfPidfdsForPID(t, cmd.Process.Pid)

	origHandle := processHasKernelHandleFn
	var aliasDetected atomic.Bool
	processHasKernelHandleFn = func(c *exec.Cmd) bool {
		if countProcSelfPidfdsForPID(t, c.Process.Pid) > baseline {
			aliasDetected.Store(true)
		}
		return false
	}
	defer func() { processHasKernelHandleFn = origHandle }()

	// Hold cmd.Wait() behind waitBeforeReapInWaitFn until the concurrent Pin
	// goroutine exits so os/exec.(*Cmd).Wait writing cmd.ProcessState does not
	// race with Pin reading cmd.ProcessState after acquirePinForWait completes.
	origWait := waitBeforeReapInWaitFn
	allowWait := make(chan struct{})
	var allowWaitOnce sync.Once
	closeAllowWait := func() { allowWaitOnce.Do(func() { close(allowWait) }) }
	waitBeforeReapInWaitFn = func(c *exec.Cmd) bool {
		<-allowWait
		return origWait(c)
	}
	defer func() {
		closeAllowWait()
		waitBeforeReapInWaitFn = origWait
	}()

	guard := &ReapGuard{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = guard.Pin(cmd)
		}
		closeAllowWait()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	_, _ = WaitWithContext(ctx, cmd, guard, nil)
	wg.Wait()
	guard.ClosePin()

	if aliasDetected.Load() {
		t.Fatalf("concurrent Pin + WaitWithContext observed a sibling pidfd in /proc/self/fd during probe")
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got != 0 {
		t.Fatalf("expected 0 pidfds for reaped PID %d after WaitWithContext + ClosePin, got %d (leaked pidfd)", cmd.Process.Pid, got)
	}
}

func TestWaitWithContextIgnoresConcurrentClosePinWhileWaitActive(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	// Simulate Linux where Go lacks CLONE_PIDFD (safePostReapKill=false) and
	// KillProcessGroup fails (no Setpgid), so cancellation relies strictly on
	// ownedPin.Signal(SIGKILL).
	origHandle := processHasKernelHandleFn
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return false }
	defer func() { processHasKernelHandleFn = origHandle }()

	origWait := waitBeforeReapInWaitFn
	waitEntered := make(chan struct{})
	waitBeforeReapInWaitFn = func(c *exec.Cmd) bool {
		close(waitEntered)
		return origWait(c)
	}
	defer func() { waitBeforeReapInWaitFn = origWait }()

	cmd := exec.Command("sleep", "5")
	cmd.WaitDelay = 500 * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	guard := &ReapGuard{}
	if !guard.Pin(cmd) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("expected guard.Pin(cmd) to succeed")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-waitEntered
		// Concurrent ClosePin while WaitWithContext is in-flight must NOT close ownedPin.
		guard.ClosePin()
		cancel()
	}()

	waitErr, _ := WaitWithContext(ctx, cmd, guard, nil)
	if waitErr == nil {
		t.Fatalf("expected cancellation error")
	}
	if strings.Contains(waitErr.Error(), "process group kill failed without safe leader fallback") {
		t.Fatalf("concurrent ClosePin broke ownedPin SIGKILL fallback: %v", waitErr)
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got != 0 {
		t.Fatalf("expected 0 pidfds for reaped PID %d after WaitWithContext, got %d", cmd.Process.Pid, got)
	}
}

func TestWaitWithContextBoundedFallbackReleasesPinAndKeepsWaitInFlight(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	origWait := waitBeforeReapInWaitFn
	origHandle := processHasKernelHandleFn
	origSend := pidfdSendSignalFn
	defer func() {
		waitBeforeReapInWaitFn = origWait
		processHasKernelHandleFn = origHandle
		pidfdSendSignalFn = origSend
	}()

	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return false }
	pidfdSendSignalFn = func(_ int, _ unix.Signal, _ *unix.Siginfo, _ int) error {
		return syscall.EPERM
	}

	cmd := exec.Command("sleep", "5")
	cmd.WaitDelay = 80 * time.Millisecond
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	baseline := countProcSelfPidfdsForPID(t, cmd.Process.Pid)

	guard := &ReapGuard{}
	if !guard.Pin(cmd) {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		t.Fatalf("expected guard.Pin(cmd) to succeed")
	}
	waiterDone := func() bool {
		guard.mu.Lock()
		defer guard.mu.Unlock()
		return !guard.waitInFlight && guard.reaped
	}
	defer func() {
		_ = cmd.Process.Kill()
		deadline := time.Now().Add(2 * time.Second)
		for !waiterDone() && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	waitErr, timedOut := WaitWithContext(ctx, cmd, guard, nil)
	if !timedOut || waitErr == nil || !strings.Contains(waitErr.Error(), "process group kill failed without safe leader fallback") {
		t.Fatalf("expected bounded-fallback timeout error, got (err=%v, timedOut=%v)", waitErr, timedOut)
	}

	guard.mu.Lock()
	inFlight := guard.waitInFlight
	pinOwned := guard.pinOwnedByWaiter
	guard.mu.Unlock()
	if pinOwned {
		t.Fatalf("expected pinOwnedByWaiter=false after bounded-fallback return")
	}
	if !inFlight {
		t.Fatalf("expected waitInFlight=true while background cmd.Wait() is still blocked")
	}
	if guard.Pinned() {
		t.Fatalf("expected guard pin released after bounded-fallback return")
	}
	// Concurrent Pin while cmd.Wait() is still blocked must fail closed without racing cmd.ProcessState.
	if guard.Pin(cmd) {
		t.Fatalf("expected Pin(cmd) to fail closed while background cmd.Wait() is still in flight")
	}
	guard.ClosePin()
	if guard.Pinned() {
		t.Fatalf("expected guard pin to remain released after ClosePin")
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got > baseline {
		t.Fatalf("expected <= baseline (%d) pidfds after bounded-fallback return + ClosePin, got %d (leaked pidfd)", baseline, got)
	}

	// Terminate child and wait for the background waiter goroutine to exit before restoring hooks.
	_ = cmd.Process.Kill()
	deadline := time.Now().Add(2 * time.Second)
	for !waiterDone() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !waiterDone() {
		t.Fatalf("expected background waiter goroutine to clear waitInFlight and mark reaped after child exit")
	}
	if guard.Pin(cmd) {
		t.Fatalf("expected Pin(cmd) to fail closed after reap")
	}
}
