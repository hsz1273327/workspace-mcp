//go:build unix

package runtime

import (
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestRound28RunBoundedCombinedOutputReturnsPromptlyWithEscapedChild(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	cmd := exec.CommandContext(ctx, "sh", "-c", "(sleep 30) & sleep 30")
	start := time.Now()
	_, err := runBoundedCombinedOutput(ctx, cmd, 4096)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected timeout error from runBoundedCombinedOutput")
	}
	if elapsed > 4*time.Second {
		t.Fatalf("runBoundedCombinedOutput hung for %v despite process group + WaitDelay", elapsed)
	}
}
