//go:build unix

package procutil

import (
	"context"
	"os/exec"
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
