//go:build linux

package procutil

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReapGuardPinAndWaitWithContextAvoidSelfPidfdAliasing(t *testing.T) {
	origHandle := processHasKernelHandleFn
	origSafe := osProcessKillSafeAfterReapFn
	origWaitSafe := processKillSafeAfterReapInWaitFn
	defer func() {
		processHasKernelHandleFn = origHandle
		osProcessKillSafeAfterReapFn = origSafe
		processKillSafeAfterReapInWaitFn = origWaitSafe
	}()

	var probeCalls atomic.Int32
	osProcessKillSafeAfterReapFn = func() bool { return true }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool {
		probeCalls.Add(1)
		return false
	}
	processKillSafeAfterReapInWaitFn = func(_ *exec.Cmd) bool {
		t.Fatal("WaitWithContext must reuse existing guard pin instead of re-probing /proc/self/fd")
		return true
	}

	cmd := exec.Command("true")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	guard := &ReapGuard{}
	if !guard.Pin(cmd) {
		_ = cmd.Wait()
		t.Skip("pidfd_open unavailable in this environment")
	}
	if guard.SafePostReapKill() {
		_ = cmd.Wait()
		t.Fatal("expected SafePostReapKill=false when processHasKernelHandleFn=false")
	}
	if _, timedOut := WaitWithContext(context.Background(), cmd, guard, nil); timedOut {
		t.Fatal("unexpected timedOut=true for nil ctx")
	}
	if probeCalls.Load() != 1 {
		t.Fatalf("probeCalls = %d, want 1", probeCalls.Load())
	}
}

func TestHasExactEnvironEntryNegativeCases(t *testing.T) {
	env := []byte("KEY=VALX\x00XKEY=VAL\x00KEY=VAL\x00")
	if !hasExactEnvironEntry(env, []byte("KEY=VAL")) {
		t.Fatal("expected exact KEY=VAL match")
	}
	neg := []byte("KEY=VALX\x00XKEY=VAL\x00OTHER=1\x00")
	if hasExactEnvironEntry(neg, []byte("KEY=VAL")) {
		t.Fatal("hasExactEnvironEntry must reject prefix/suffix substrings")
	}
	if hasExactEnvironEntry(nil, []byte("KEY=VAL")) {
		t.Fatal("hasExactEnvironEntry must return false on empty env")
	}
}

func TestSignalTaggedPIDsUsesHookAndSkipsSelfAndInit(t *testing.T) {
	origSend := pidfdSendSignalFn
	defer func() { pidfdSendSignalFn = origSend }()

	var sendCalls atomic.Int32
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error {
		sendCalls.Add(1)
		return nil
	}

	const tagKey = "WORKSPACE_MCP_TEST_R26_TAG"
	const tagVal = "match-me-123"
	cmd := exec.Command("sleep", "5")
	cmd.Env = append(os.Environ(), tagKey+"="+tagVal)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	signaled := make(map[int]struct{})
	found := signalTaggedPIDs([]byte(tagKey+"="+tagVal), os.Getpid(), syscall.SIGKILL, signaled)
	if found == 0 || sendCalls.Load() == 0 {
		t.Fatalf("expected signalTaggedPIDs to route through pidfdSendSignalFn (found=%d, sendCalls=%d)", found, sendCalls.Load())
	}
	if _, ok := signaled[os.Getpid()]; ok {
		t.Fatal("signalTaggedPIDs must never signal self PID")
	}
	if _, ok := signaled[1]; ok {
		t.Fatal("signalTaggedPIDs must never signal init PID 1")
	}
}

func TestProcessGroupPinSignalEdgeCases(t *testing.T) {
	var nilPin *ProcessGroupPin
	if err := nilPin.Signal(syscall.SIGKILL); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("nilPin.Signal = %v, want os.ErrProcessDone", err)
	}

	cmd := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pin := PinProcessGroup(cmd)
	if !pin.Pinned() {
		t.Skip("pidfd_open unavailable in this environment")
	}
	if err := pin.Signal(0); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("pin.Signal(0) = %v, want os.ErrProcessDone", err)
	}
	if err := pin.Signal(-1); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("pin.Signal(-1) = %v, want os.ErrProcessDone", err)
	}
	pin.Close()
	if err := pin.Signal(syscall.SIGKILL); !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("closed pin.Signal = %v, want os.ErrProcessDone", err)
	}
}

func TestReapGuardDoublePinDetachesPreviousPin(t *testing.T) {
	origHandle := processHasKernelHandleFn
	origSafe := osProcessKillSafeAfterReapFn
	defer func() {
		processHasKernelHandleFn = origHandle
		osProcessKillSafeAfterReapFn = origSafe
	}()

	var probeCalls atomic.Int32
	osProcessKillSafeAfterReapFn = func() bool { return true }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool {
		probeCalls.Add(1)
		return false
	}

	cmd := exec.Command("sleep", "5")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	guard := &ReapGuard{}
	if !guard.Pin(cmd) {
		t.Skip("pidfd_open unavailable in this environment")
	}
	defer guard.ClosePin()
	if !guard.Pin(cmd) {
		t.Fatal("expected second guard.Pin(cmd) to succeed")
	}
	if guard.SafePostReapKill() {
		t.Fatal("expected SafePostReapKill=false after double Pin when processHasKernelHandleFn=false")
	}
	if probeCalls.Load() != 2 {
		t.Fatalf("probeCalls = %d, want 2", probeCalls.Load())
	}
}
