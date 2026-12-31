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

func countProcSelfPidfdsForPID(t *testing.T, pid int) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("os.ReadDir(/proc/self/fd): %v", err)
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

func TestWaitWithContextBoundedFallbackTransitionsToWaitFallbackAndRejectsConcurrentCalls(t *testing.T) {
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

	var waitHookCalls atomic.Int32
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool {
		waitHookCalls.Add(1)
		return false
	}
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
	defer func() {
		_ = cmd.Process.Kill()
		select {
		case <-guard.WaitDone():
		case <-time.After(2 * time.Second):
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	waitErr, timedOut := WaitWithContext(ctx, cmd, guard, nil)
	if !timedOut || waitErr == nil || !strings.Contains(waitErr.Error(), "process group kill failed without safe leader fallback") {
		t.Fatalf("expected bounded-fallback timeout error, got (err=%v, timedOut=%v)", waitErr, timedOut)
	}

	if !guard.WaitInFlight() || guard.IsReaped() {
		t.Fatalf("expected WaitInFlight()=true and IsReaped()=false after bounded-fallback return, got (inFlight=%v, reaped=%v)", guard.WaitInFlight(), guard.IsReaped())
	}
	select {
	case <-guard.WaitDone():
		t.Fatal("expected WaitDone() to remain open while background cmd.Wait() is still blocked")
	default:
	}
	if guard.Pinned() {
		t.Fatalf("expected guard pin released after bounded-fallback return")
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got > baseline {
		t.Fatalf("expected <= baseline (%d) pidfds after bounded-fallback return, got %d (leaked pidfd)", baseline, got)
	}
	// Concurrent Pin while cmd.Wait() is still blocked must fail closed without racing cmd.ProcessState.
	if guard.Pin(cmd) {
		t.Fatalf("expected Pin(cmd) to fail closed while in reapStateWaitFallback")
	}
	// Concurrent second WaitWithContext while in reapStateWaitFallback must fail closed without spawning a waiter.
	err2, timedOut2 := WaitWithContext(context.Background(), cmd, guard, nil)
	if !errors.Is(err2, ErrWaitAlreadyInFlight) || timedOut2 {
		t.Fatalf("second WaitWithContext = (err=%v, timedOut=%v), want (ErrWaitAlreadyInFlight, false)", err2, timedOut2)
	}
	if got := waitHookCalls.Load(); got != 1 {
		t.Fatalf("expected waitBeforeReapInWaitFn called once, got %d", got)
	}
	guard.ClosePin()

	// Terminate child and wait for the background waiter goroutine via public WaitDone().
	_ = cmd.Process.Kill()
	select {
	case <-guard.WaitDone():
	case <-time.After(2 * time.Second):
		t.Fatalf("expected guard.WaitDone() to close after child exit")
	}
	if guard.WaitInFlight() || !guard.IsReaped() {
		t.Fatalf("expected WaitInFlight()=false and IsReaped()=true after WaitDone(), got (inFlight=%v, reaped=%v)", guard.WaitInFlight(), guard.IsReaped())
	}
	if guard.Pin(cmd) {
		t.Fatalf("expected Pin(cmd) to fail closed after reapStateReaped")
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got != 0 {
		t.Fatalf("expected 0 pidfds for reaped PID %d, got %d", cmd.Process.Pid, got)
	}
}

func TestWaitWithContextConcurrentClosePinPreservesOwnedPinFallback(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	origWait := waitBeforeReapInWaitFn
	origHandle := processHasKernelHandleFn
	defer func() {
		waitBeforeReapInWaitFn = origWait
		processHasKernelHandleFn = origHandle
	}()

	waitEntered := make(chan struct{})
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool {
		close(waitEntered)
		return false
	}
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return false }

	cmd := exec.Command("sleep", "5")
	cmd.WaitDelay = 200 * time.Millisecond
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
		// Concurrent ClosePin while in reapStateWaiting must NOT close ownedPin.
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

func TestReapGuardConcurrentInterleavingZeroPidfdLeak(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	for i := 0; i < 15; i++ {
		cmd := exec.Command("sleep", "5")
		ConfigureManagedProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatalf("iter %d cmd.Start: %v", i, err)
		}
		pid := cmd.Process.Pid
		guard := &ReapGuard{}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)

		var wg sync.WaitGroup
		wg.Add(4)
		go func() {
			defer wg.Done()
			_, _ = WaitWithContext(ctx, cmd, guard, nil)
		}()
		go func() {
			defer wg.Done()
			_ = guard.Pin(cmd)
			guard.ClosePin()
		}()
		go func() {
			defer wg.Done()
			_, _ = WaitWithContext(ctx, cmd, guard, nil)
		}()
		go func() {
			defer wg.Done()
			guard.DoIfNotReaped(func() {})
			if i%3 == 0 {
				guard.MarkReaped()
			}
		}()
		wg.Wait()
		cancel()
		guard.ClosePin()

		if got := countProcSelfPidfdsForPID(t, pid); got != 0 {
			t.Fatalf("iter %d: leaked %d pidfds for reaped PID %d", i, got, pid)
		}
	}
}

func TestWaitWithContextAlreadyReapedCmdMarksGuardReapedAndClosesPin(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("true")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	pid := cmd.Process.Pid
	guard := &ReapGuard{}
	if !guard.Pin(cmd) {
		_ = cmd.Wait()
		t.Fatalf("expected guard.Pin(cmd) to succeed")
	}
	// Reap externally before WaitWithContext is invoked.
	if err := cmd.Wait(); err != nil {
		guard.ClosePin()
		t.Fatalf("external cmd.Wait: %v", err)
	}

	waitErr, timedOut := WaitWithContext(context.Background(), cmd, guard, nil)
	if waitErr == nil || timedOut {
		t.Fatalf("WaitWithContext(already-reaped cmd) = (err=%v, timedOut=%v), want (non-nil, false)", waitErr, timedOut)
	}
	if !guard.IsReaped() {
		t.Fatalf("expected callerGuard.IsReaped() == true after already-reaped WaitWithContext")
	}
	if guard.Pinned() {
		t.Fatalf("expected callerGuard pin closed after already-reaped WaitWithContext")
	}
	if got := countProcSelfPidfdsForPID(t, pid); got != 0 {
		t.Fatalf("expected 0 pidfds for already-reaped PID %d, got %d", pid, got)
	}
}

func TestProcessGroupPinConcurrentSignalAndClose(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	cmd := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pin := PinProcessGroup(cmd)
	if !pin.Pinned() {
		t.Fatalf("expected PinProcessGroup to succeed")
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			_ = pin.Signal(syscall.SIGCONT)
		}
	}()
	go func() {
		defer wg.Done()
		pin.Close()
	}()
	go func() {
		defer wg.Done()
		pin.Close()
	}()
	wg.Wait()
	if pin.Pinned() {
		t.Fatalf("expected pin closed after concurrent Close")
	}
}


func TestAcquireForWaitConcurrentMarkReapedClosesDiscardedPin(t *testing.T) {
	if !probeLinuxPidfdUsable() {
		t.Skip("pidfd not supported in this environment")
	}
	origSafe := processKillSafeAfterReapInWaitFn
	defer func() { processKillSafeAfterReapInWaitFn = origSafe }()

	probeEntered := make(chan struct{})
	probeRelease := make(chan struct{})
	processKillSafeAfterReapInWaitFn = func(c *exec.Cmd) bool {
		close(probeEntered)
		<-probeRelease
		return origSafe(c)
	}

	cmd := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}
	baseline := countProcSelfPidfdsForPID(t, cmd.Process.Pid)

	guard := &ReapGuard{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	resultCh := make(chan struct {
		err      error
		timedOut bool
	}, 1)
	go func() {
		err, timedOut := WaitWithContext(ctx, cmd, guard, nil)
		resultCh <- struct {
			err      error
			timedOut bool
		}{err: err, timedOut: timedOut}
	}()

	// Wait until acquireForWait has transitioned Init -> Waiting and is inside the unlocked probe.
	select {
	case <-probeEntered:
	case <-time.After(2 * time.Second):
		cancel()
		close(probeRelease)
		t.Fatal("timed out waiting for acquireForWait probe")
	}

	// Concurrently call MarkReaped() while the probe is paused: Waiting -> ReapingWait.
	guard.MarkReaped()
	if !guard.IsReaped() || !guard.WaitInFlight() {
		close(probeRelease)
		cancel()
		t.Fatalf("expected IsReaped()=true and WaitInFlight()=true during ReapingWait, got (reaped=%v, inFlight=%v)", guard.IsReaped(), guard.WaitInFlight())
	}
	close(probeRelease)

	// Give acquireForWait a moment to finish probing and discard/close the freshly opened pin.
	time.Sleep(30 * time.Millisecond)
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got > baseline {
		cancel()
		<-resultCh
		t.Fatalf("expected discarded pin to be closed (<= baseline %d pidfds), got %d", baseline, got)
	}

	cancel()
	select {
	case res := <-resultCh:
		if res.err == nil {
			t.Fatal("expected non-nil error after canceling sleep")
		}
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("WaitWithContext hung after concurrent MarkReaped during acquireForWait probe")
	}

	select {
	case <-guard.WaitDone():
	case <-time.After(2 * time.Second):
		t.Fatal("expected guard.WaitDone() to be closed after WaitWithContext returned")
	}
	if guard.WaitInFlight() || !guard.IsReaped() {
		t.Fatalf("expected terminal state after WaitWithContext, got (inFlight=%v, reaped=%v)", guard.WaitInFlight(), guard.IsReaped())
	}
	if got := countProcSelfPidfdsForPID(t, cmd.Process.Pid); got != 0 {
		t.Fatalf("expected 0 pidfds after reap, got %d", got)
	}
}
