//go:build unix

package procutil

import (
	"context"
	"os/exec"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestWaitWithContextSkipsProcessKillAfterWaitBeforeReapLeaderExit(t *testing.T) {
	origPin := pinProcessGroupInWaitFn
	origWait := waitBeforeReapInWaitFn
	origKill := processKillFallbackFn
	defer func() {
		pinProcessGroupInWaitFn = origPin
		waitBeforeReapInWaitFn = origWait
		processKillFallbackFn = origKill
	}()

	var fallbackCalls atomic.Int32
	pinProcessGroupInWaitFn = func(_ *exec.Cmd) *ProcessGroupPin { return nil }
	processKillFallbackFn = func(cmd *exec.Cmd) error {
		fallbackCalls.Add(1)
		return cmd.Process.Kill()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	waitBeforeReapInWaitFn = func(cmd *exec.Cmd) bool {
		ok := WaitBeforeReap(cmd)
		// Cancel right as WaitBeforeReap observes natural leader exit, so ctx.Done
		// races with MarkReaped() + cmd.Wait().
		cancel()
		return ok
	}

	cmd := exec.Command("sh", "-c", "exit 0")
	ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitErr, timedOut := WaitWithContext(ctx, cmd, nil, nil)
	if waitErr != nil || timedOut {
		t.Fatalf("WaitWithContext = (err=%v, timedOut=%v), want (nil, false)", waitErr, timedOut)
	}
	if got := fallbackCalls.Load(); got != 0 {
		t.Fatalf("processKillFallbackFn called %d times after WaitBeforeReap leader exit, want 0", got)
	}
}

func TestKillProcessGroupOrProcessPreservesNonSIGKILLSignal(t *testing.T) {
	// Start a child WITHOUT Setpgid so KillProcessGroup(-pid) fails with ESRCH
	// (when it is not a PGID leader) or verify via trap that SIGTERM is delivered
	// rather than being upgraded to SIGKILL.
	cmd := exec.Command("sh", "-c", "trap 'exit 42' TERM; while :; do sleep 0.05; done")
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	KillProcessGroupOrProcess(cmd, syscall.SIGTERM)
	err := cmd.Wait()
	if code := ExtractExitCode(cmd, err); code != 42 {
		t.Fatalf("expected trapped SIGTERM exit code 42 (not SIGKILL), got code=%d err=%v", code, err)
	}
}
