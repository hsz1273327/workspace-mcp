package subagent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestR22DrainDetailedPreCanceledCtxStillCleansDockerContainers(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script test")
	}
	tmpDir := t.TempDir()
	rmMarker := filepath.Join(tmpDir, "rm-called")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "rm" ]; then
  echo "$@" > "` + rmMarker + `"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, tmpDir, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Register an active run that will not finish before the pre-canceled ctx,
	// plus a managed container that must still be cleaned up via bounded background ctx.
	eng.activeMu.Lock()
	eng.activeCount = 1
	eng.activeMu.Unlock()
	eng.mu.Lock()
	eng.containers["ws-stuck"] = &managedContainer{name: "ws-stuck", repoRoot: tmpDir, running: true}
	eng.mu.Unlock()

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	runsDrained, containersCleaned := eng.DrainDetailed(canceledCtx)
	if runsDrained {
		t.Fatalf("expected runsDrained=false while active run has not exited")
	}
	if !containersCleaned {
		t.Fatalf("expected containersCleaned=true via bounded cleanup even with pre-canceled ctx")
	}
	if _, statErr := os.Stat(rmMarker); statErr != nil {
		t.Fatalf("expected fake docker rm to run during bounded cleanup, marker missing: %v", statErr)
	}
	eng.activeMu.Lock()
	eng.activeCount = 0
	eng.activeMu.Unlock()
}
