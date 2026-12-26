package task

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadContainerFile_CanceledByShutdownAndDrain(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/demo-r5"
	repoDir := filepath.Join(root, "github.com", "org", "demo-r5")
	if err := os.MkdirAll(filepath.Join(repoDir, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeBin := t.TempDir()
	startedMarker := filepath.Join(t.TempDir(), "started")
	fakeDocker := filepath.Join(fakeBin, "docker")
	if err := os.WriteFile(fakeDocker, []byte("#!/bin/sh\nif [ \"$1\" = \"ps\" ]; then echo fake-container-id; exit 0; fi\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	fakeDevContainer := filepath.Join(fakeBin, "fake-devcontainer")
	script := "#!/bin/sh\ntouch \"" + startedMarker + "\"\nexec sleep 30\n"
	if err := os.WriteFile(fakeDevContainer, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, fakeDevContainer)
	output := security.NewOutputProcessor("", 4096, nil)
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 30 * time.Second,
		MaxSyncTimeout:     60 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	done := make(chan error, 1)
	go func() {
		_, readErr := mgr.ReadContainerFile(context.Background(), proj, "/tmp/demo.txt", 1024)
		done <- readErr
	}()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedMarker); statErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, statErr := os.Stat(startedMarker); statErr != nil {
		t.Fatalf("fake-devcontainer did not start in time: %v", statErr)
	}

	mgr.CancelActiveRuns()

	drainCtx, drainCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer drainCancel()
	drainStart := time.Now()
	if !mgr.Drain(drainCtx) {
		t.Fatalf("expected Drain to complete promptly after CancelActiveRuns")
	}
	if elapsed := time.Since(drainStart); elapsed > 2*time.Second {
		t.Fatalf("Drain took too long (%v); ReadContainerFile was likely not canceled", elapsed)
	}

	select {
	case readErr := <-done:
		if readErr == nil {
			t.Fatalf("expected ReadContainerFile to fail after CancelActiveRuns")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ReadContainerFile goroutine did not exit after CancelActiveRuns")
	}
}
