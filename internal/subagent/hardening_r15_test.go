package subagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSubagentDockerCleanup_RemovesOrphanOnRunErrorAndShutdown_R15(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "docker.calls")
	fakeDocker := filepath.Join(t.TempDir(), "docker")
	script := "#!/bin/sh\necho \"$@\" >> \"" + logFile + "\"\nif [ \"$1\" = \"inspect\" ]; then exit 1; fi\nif [ \"$1\" = \"run\" ]; then echo 'simulated cancel' >&2; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}

	eng := &Engine{
		runtime:      "docker",
		dockerBinary: fakeDocker,
		output:       security.NewOutputProcessor(t.TempDir(), 4096, nil),
		containers: map[string]*managedContainer{
			"orphan-unmarked": {name: "orphan-unmarked", running: false},
		},
	}

	err := eng.ensureDispatchDockerContainer(context.Background(), "failed-run-ctr", t.TempDir(), os.Environ())
	if err == nil {
		t.Fatal("expected ensureDispatchDockerContainer to fail on simulated docker run error")
	}

	eng.Shutdown()

	raw, readErr := os.ReadFile(logFile)
	if readErr != nil {
		t.Fatalf("read docker calls: %v", readErr)
	}
	calls := string(raw)
	if strings.Count(calls, "rm -f failed-run-ctr") < 2 {
		t.Fatalf("expected best-effort rm -f after docker run failure, got calls:\n%s", calls)
	}
	if !strings.Contains(calls, "rm -f orphan-unmarked") {
		t.Fatalf("expected Shutdown to remove tracked container even when running=false, got calls:\n%s", calls)
	}
}
