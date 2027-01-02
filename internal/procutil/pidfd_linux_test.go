//go:build linux

package procutil

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPidfdUnavailableFailClosedLinux(t *testing.T) {
	orig := pidfdOpenFn
	pidfdOpenFn = func(_ int, _ int) (int, error) {
		return -1, unix.EPERM
	}
	defer func() { pidfdOpenFn = orig }()

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sleep", "10")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if pin := PinProcessGroup(cmd); pin != nil || pin.Pinned() {
		t.Fatalf("expected nil/unpinned ProcessGroupPin when pidfd_open returns EPERM")
	}
	waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	if waitErr == nil || !timedOut {
		t.Fatalf("WaitWithContext(unpinned timeout) = (%v, %v), want (non-nil, true)", waitErr, timedOut)
	}
	if killed := KillTaggedProcesses("WORKSPACE_MCP_TEST_TAG", "never-used", syscall.SIGKILL); killed != 0 {
		t.Fatalf("KillTaggedProcesses with EPERM pidfd_open = %d, want 0", killed)
	}
}

func TestWaitWithContextUnpinnedLeaderExitKillsLingeringChildLinux(t *testing.T) {
	orig := pidfdOpenFn
	pidfdOpenFn = func(_ int, _ int) (int, error) {
		return -1, unix.EPERM
	}
	defer func() { pidfdOpenFn = orig }()

	pidFile := filepath.Join(t.TempDir(), "child.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	// Leader spawns a lingering same-PGID child holding stdout open and exits 0 immediately.
	cmd := exec.CommandContext(ctx, "sh", "-c",
		`sh -c 'echo $$ > "$1"; sleep 30' _ "$1" & while [ ! -s "$1" ]; do sleep 0.01; done; exit 0`,
		"_", pidFile)
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}

	start := time.Now()
	_, _ = WaitWithContext(ctx, cmd, nil, nil)
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("WaitWithContext stalled for %v on unpinned leader exit with lingering child", elapsed)
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid file: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 1 {
		t.Fatalf("invalid child pid %q: %v", string(raw), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("lingering same-PGID child %d survived unpinned WaitWithContext", childPID)
}

func TestWaitWithContextPinnedNormalExitQuiescesLingeringChildLinux(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child-pinned.pid")
	cmd := exec.Command("sh", "-c",
		`sh -c 'echo $$ > "$1"; sleep 30' _ "$1" </dev/null >/dev/null 2>&1 & while [ ! -s "$1" ]; do sleep 0.01; done; exit 0`,
		"_", pidFile)
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err, timedOut := WaitWithContext(context.Background(), cmd, nil, nil); err != nil || timedOut {
		t.Fatalf("WaitWithContext(pinned normal exit) = (%v, %v), want (nil, false)", err, timedOut)
	}

	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("read child pid file: %v", err)
	}
	childPID, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || childPID <= 1 {
		t.Fatalf("invalid child pid %q: %v", string(raw), err)
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("lingering same-PGID child %d survived pinned WaitWithContext normal exit", childPID)
}

func TestProcessGroupPinPinnedFalseAfterCloseLinux(t *testing.T) {
	cmd := exec.Command("sleep", "10")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	pin := PinProcessGroup(cmd)
	if !pin.Pinned() {
		t.Skip("pidfd_open unavailable in this environment")
	}
	pin.Close()
	if pin.Pinned() {
		t.Fatalf("expected Pinned() == false after Close()")
	}
}

func TestReapGuardDoIfNotReapedRefusesAfterMarkReapedEvenWhenPinnedLinux(t *testing.T) {
	cmd := exec.Command("sleep", "10")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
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

	guard.MarkReaped()
	called := false
	if ok := guard.DoIfNotReaped(func() { called = true }); ok || called {
		t.Fatalf("DoIfNotReaped ran after MarkReaped while pinned (ok=%v called=%v); pidfd does not reserve numeric PID/PGID", ok, called)
	}
}

func TestProbeLinuxPidfdUsableRequiresFullSyscallSet(t *testing.T) {
	origOpen := pidfdOpenFn
	origSend := pidfdSendSignalFn
	origWait := waitidPidfdFn
	defer func() {
		pidfdOpenFn = origOpen
		pidfdSendSignalFn = origSend
		waitidPidfdFn = origWait
	}()

	// 1. pidfd_open succeeds, but pidfd_send_signal is blocked (EPERM).
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error { return unix.EPERM }
	waitidPidfdFn = func(int) error { return unix.ECHILD }
	if probeLinuxPidfdUsable() {
		t.Fatal("probeLinuxPidfdUsable() = true when pidfd_send_signal returns EPERM, want false")
	}

	// 2. pidfd_open and pidfd_send_signal succeed, but waitid(P_PIDFD) is blocked (ENOSYS).
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error { return nil }
	waitidPidfdFn = func(int) error { return unix.ENOSYS }
	if probeLinuxPidfdUsable() {
		t.Fatal("probeLinuxPidfdUsable() = true when waitid(P_PIDFD) returns ENOSYS, want false")
	}

	// 3. waitid(P_PIDFD) returns EPERM (seccomp).
	waitidPidfdFn = func(int) error { return unix.EPERM }
	if probeLinuxPidfdUsable() {
		t.Fatal("probeLinuxPidfdUsable() = true when waitid(P_PIDFD) returns EPERM, want false")
	}

	// 4. All three syscalls permitted (ECHILD on self pidfd is expected).
	waitidPidfdFn = func(int) error { return unix.ECHILD }
	if !probeLinuxPidfdUsable() {
		t.Fatal("probeLinuxPidfdUsable() = false when all pidfd syscalls are permitted, want true")
	}
}

func TestProbeLinuxPidfdUsableRequiresClonePidfdHandle(t *testing.T) {
	origSend := pidfdSendSignalFn
	origWait := waitidPidfdFn
	origHandle := processHasKernelHandleFn
	origProbeHandle := probeProcessKernelHandleFn
	origUsable := linuxPidfdUsableFn
	defer func() {
		pidfdSendSignalFn = origSend
		waitidPidfdFn = origWait
		processHasKernelHandleFn = origHandle
		probeProcessKernelHandleFn = origProbeHandle
		linuxPidfdUsableFn = origUsable
	}()

	// Simulate an environment (e.g. older QEMU user-mode) where pidfd_open,
	// pidfd_send_signal, and waitid(P_PIDFD) succeed, but Go's clone(CLONE_PIDFD)
	// did not attach a kernel pidfd handle to the started child.
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error { return nil }
	waitidPidfdFn = func(int) error { return unix.ECHILD }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return false }
	probeProcessKernelHandleFn = func(_ *exec.Cmd) (bool, error) { return false, nil }
	linuxPidfdUsableFn = probeLinuxPidfdUsable

	if probeLinuxPidfdUsable() {
		t.Fatal("probeLinuxPidfdUsable() = true when child lacks CLONE_PIDFD handle, want false")
	}
	if OSProcessKillSafeAfterReap() {
		t.Fatal("OSProcessKillSafeAfterReap() = true when child lacks CLONE_PIDFD handle, want false")
	}
}

func TestLinuxPidfdUsableRetriesEINTRAndAvoidsPermanentTransientNegativeCache(t *testing.T) {
	origOpen := pidfdOpenFn
	origSend := pidfdSendSignalFn
	origWait := waitidPidfdFn
	origProcSelf := procSelfHasPidfdForPIDFn
	origProbeHandle := probeProcessKernelHandleFn
	origClone := linuxClonePidfdUsableFn
	origResolve := resolveTrueBinaryFn
	origState := linuxPidfdProbeState.Load()
	defer func() {
		pidfdOpenFn = origOpen
		pidfdSendSignalFn = origSend
		waitidPidfdFn = origWait
		procSelfHasPidfdForPIDFn = origProcSelf
		probeProcessKernelHandleFn = origProbeHandle
		linuxClonePidfdUsableFn = origClone
		resolveTrueBinaryFn = origResolve
		linuxPidfdProbeState.Store(origState)
	}()

	openStubFD := func(int, int) (int, error) {
		return unix.Open("/dev/null", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	}

	// 1. waitidPidfdFn returning EINTR transiently must be retried and succeed.
	waitCalls := 0
	pidfdOpenFn = openStubFD
	pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error { return nil }
	waitidPidfdFn = func(int) error {
		waitCalls++
		if waitCalls < 3 {
			return unix.EINTR
		}
		return unix.ECHILD
	}
	linuxClonePidfdUsableFn = func() pidfdProbeState { return pidfdStateSupported }
	linuxPidfdProbeState.Store(int32(pidfdStateUnknown))
	if !linuxPidfdUsable() {
		t.Fatal("linuxPidfdUsable() = false after transient EINTR on waitid, want true")
	}
	if waitCalls != 3 {
		t.Fatalf("waitid calls = %d, want 3 (2 EINTR retries + 1 ECHILD)", waitCalls)
	}

	// 2. Transient errors (EMFILE, EAGAIN, missing true binary) fail closed on the
	// current call but must NOT be permanently negative-cached.
	for _, tc := range []struct {
		name  string
		setup func()
	}{
		{
			name: "pidfd_open_EMFILE",
			setup: func() {
				pidfdOpenFn = func(int, int) (int, error) { return -1, unix.EMFILE }
			},
		},
		{
			name: "pidfd_open_EAGAIN",
			setup: func() {
				pidfdOpenFn = func(int, int) (int, error) { return -1, unix.EAGAIN }
			},
		},
		{
			name: "clone_probe_missing_true_binary",
			setup: func() {
				pidfdOpenFn = openStubFD
				resolveTrueBinaryFn = func() (string, error) { return "", exec.ErrNotFound }
				linuxClonePidfdUsableFn = probeLinuxClonePidfdUsable
			},
		},
		{
			name: "clone_probe_proc_inspect_EMFILE",
			setup: func() {
				pidfdOpenFn = openStubFD
				procSelfHasPidfdForPIDFn = func(int) (bool, error) { return false, unix.EMFILE }
				probeProcessKernelHandleFn = probeProcessKernelHandle
				linuxClonePidfdUsableFn = probeLinuxClonePidfdUsable
			},
		},
		{
			name: "waitid_EINTR_retry_cap_exhausted",
			setup: func() {
				pidfdOpenFn = openStubFD
				waitidPidfdFn = func(int) error { return unix.EINTR }
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			linuxPidfdProbeState.Store(int32(pidfdStateUnknown))
			pidfdOpenFn = openStubFD
			pidfdSendSignalFn = func(int, unix.Signal, *unix.Siginfo, int) error { return nil }
			waitidPidfdFn = func(int) error { return unix.ECHILD }
			resolveTrueBinaryFn = origResolve
			procSelfHasPidfdForPIDFn = origProcSelf
			probeProcessKernelHandleFn = origProbeHandle
			linuxClonePidfdUsableFn = func() pidfdProbeState { return pidfdStateSupported }
			tc.setup()

			if linuxPidfdUsable() {
				t.Fatalf("%s: expected false during transient failure", tc.name)
			}
			// Restore healthy hooks; subsequent call must recover to true.
			pidfdOpenFn = openStubFD
			waitidPidfdFn = func(int) error { return unix.ECHILD }
			resolveTrueBinaryFn = origResolve
			procSelfHasPidfdForPIDFn = origProcSelf
			probeProcessKernelHandleFn = origProbeHandle
			linuxClonePidfdUsableFn = func() pidfdProbeState { return pidfdStateSupported }
			if !linuxPidfdUsable() {
				t.Fatalf("%s: transient failure was permanently negative-cached", tc.name)
			}
		})
	}

	// 3. Permanent kernel non-support (ENOSYS) is cached so repeated calls do not re-probe.
	openCalls := 0
	pidfdOpenFn = func(int, int) (int, error) {
		openCalls++
		return -1, unix.ENOSYS
	}
	linuxPidfdProbeState.Store(int32(pidfdStateUnknown))
	if linuxPidfdUsable() {
		t.Fatal("linuxPidfdUsable() = true on ENOSYS, want false")
	}
	if linuxPidfdUsable() {
		t.Fatal("second linuxPidfdUsable() = true on cached ENOSYS, want false")
	}
	if openCalls != 1 {
		t.Fatalf("openCalls = %d after cached ENOSYS, want 1", openCalls)
	}
}
