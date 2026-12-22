package task

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRunBoundedDockerPrune_AbortsOnTimeoutWithInheritedPipeChild_R20(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix shell process-group test")
	}
	dir := t.TempDir()
	fakeDocker := filepath.Join(dir, "fake-docker.sh")
	script := "#!/bin/sh\necho 'pruning...'\nsleep 30 &\nsleep 30\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake docker script: %v", err)
	}

	orig := dockerPruneBinary
	dockerPruneBinary = fakeDocker
	t.Cleanup(func() { dockerPruneBinary = orig })

	start := time.Now()
	out, err := runBoundedDockerPrune(context.Background(), 150*time.Millisecond, 1024, "image", "prune", "-f")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("expected timeout error from stalled docker prune, got nil (out=%q)", out)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("runBoundedDockerPrune hung on inherited pipe child: elapsed=%v", elapsed)
	}
	if !strings.Contains(out, "pruning...") {
		t.Fatalf("expected partial output before timeout, got %q", out)
	}
}
