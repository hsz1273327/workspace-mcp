//go:build unix

package procutil

import (
	"context"
	"os/exec"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

func TestWaitWithContextCancelsLiveProcessWhenUnpinnedAndWaitBeforeReapFailsOnUnsafePostReapOS(t *testing.T) {
	origPin := pinProcessGroupInWaitFn
	origWait := waitBeforeReapInWaitFn
	origSafe := osProcessKillSafeAfterReapFn
	defer func() {
		pinProcessGroupInWaitFn = origPin
		waitBeforeReapInWaitFn = origWait
		osProcessKillSafeAfterReapFn = origSafe
	}()

	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	osProcessKillSafeAfterReapFn = func() bool { return false }

	cmd := exec.Command("sh", "-c", "sleep 30")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()

	start := time.Now()
	waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	elapsed := time.Since(start)
	if !timedOut || waitErr == nil {
		t.Fatalf("WaitWithContext = (err=%v, timedOut=%v), want non-nil err and timedOut=true", waitErr, timedOut)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("WaitWithContext hung for %v instead of canceling live process", elapsed)
	}
}

func TestWaitWithContextSkipsProcessKillFallbackWhenUnsafeAfterReap(t *testing.T) {
	origPin := pinProcessGroupInWaitFn
	origWait := waitBeforeReapInWaitFn
	origSafe := osProcessKillSafeAfterReapFn
	origFallback := processKillFallbackFn
	defer func() {
		pinProcessGroupInWaitFn = origPin
		waitBeforeReapInWaitFn = origWait
		osProcessKillSafeAfterReapFn = origSafe
		processKillFallbackFn = origFallback
	}()

	var fallbackCalls atomic.Int32
	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	osProcessKillSafeAfterReapFn = func() bool { return false }
	processKillFallbackFn = func(_ *exec.Cmd) error {
		fallbackCalls.Add(1)
		return nil
	}

	// Deliberately omit ConfigureManagedProcessGroup so cmd.Process.Pid is NOT a PGID
	// leader and Kill(-pid, SIGKILL) returns ESRCH, exercising the fallback decision.
	cmd := exec.Command("sh", "-c", "sleep 0.2")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, _ = WaitWithContext(ctx, cmd, nil, nil)
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("processKillFallbackFn called %d times on unsafe post-reap OS, want 0", got)
	}
}

func TestOSProcessKillSafeAfterReapRequiresLinuxPidfdCapability(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only pidfd capability test")
	}
	orig := linuxPidfdUsableFn
	defer func() { linuxPidfdUsableFn = orig }()

	linuxPidfdUsableFn = func() bool { return false }
	if OSProcessKillSafeAfterReap() {
		t.Fatal("OSProcessKillSafeAfterReap() = true when linuxPidfdUsableFn=false, want false")
	}
	linuxPidfdUsableFn = func() bool { return true }
	if !OSProcessKillSafeAfterReap() {
		t.Fatal("OSProcessKillSafeAfterReap() = false when linuxPidfdUsableFn=true, want true")
	}
}

func TestWaitWithContextSkipsProcessKillFallbackOnUnpinnedLinux(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only unpinned fallback guard test")
	}
	origPin := pinProcessGroupInWaitFn
	origWait := waitBeforeReapInWaitFn
	origSafe := osProcessKillSafeAfterReapFn
	origFallback := processKillFallbackFn
	defer func() {
		pinProcessGroupInWaitFn = origPin
		waitBeforeReapInWaitFn = origWait
		osProcessKillSafeAfterReapFn = origSafe
		processKillFallbackFn = origFallback
	}()

	var fallbackCalls atomic.Int32
	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }
	osProcessKillSafeAfterReapFn = func() bool { return true }
	processKillFallbackFn = func(_ *exec.Cmd) error {
		fallbackCalls.Add(1)
		return nil
	}

	cmd := exec.Command("sh", "-c", "sleep 0.2")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	_, _ = WaitWithContext(ctx, cmd, nil, nil)
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("processKillFallbackFn called %d times on unpinned Linux, want 0", got)
	}
}

func TestProcessKillSafeAfterReapRequiresKernelHandle(t *testing.T) {
	origSafe := osProcessKillSafeAfterReapFn
	origHandle := processHasKernelHandleFn
	origPin := pinProcessGroupInWaitFn
	origWait := waitBeforeReapInWaitFn
	origFallback := processKillFallbackFn
	defer func() {
		osProcessKillSafeAfterReapFn = origSafe
		processHasKernelHandleFn = origHandle
		pinProcessGroupInWaitFn = origPin
		waitBeforeReapInWaitFn = origWait
		processKillFallbackFn = origFallback
	}()

	osProcessKillSafeAfterReapFn = func() bool { return true }
	processHasKernelHandleFn = func(_ *exec.Cmd) bool { return false }
	waitBeforeReapInWaitFn = func(_ *exec.Cmd) bool { return false }

	var fallbackCalls atomic.Int32
	processKillFallbackFn = func(_ *exec.Cmd) error {
		fallbackCalls.Add(1)
		return nil
	}

	cmd := exec.Command("sh", "-c", "sleep 0.2")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if ProcessKillSafeAfterReap(cmd) {
		t.Fatal("ProcessKillSafeAfterReap(cmd) = true when processHasKernelHandleFn=false, want false")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, _ = WaitWithContext(ctx, cmd, nil, nil)
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("processKillFallbackFn called %d times when process lacks kernel handle, want 0", got)
	}
}
