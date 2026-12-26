package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadContainerFile_RejectsDuringActiveDevContainerLifecycle_R18(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/preview-race"
	repoRoot := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, "nonexistent-devcontainer-cli")
	mgr := NewManager(guard, router, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{})

	// Simulate an active background devcontainer_control up/rebuild on the repo.
	mgr.mu.Lock()
	mgr.activeLifecycle[repoRoot] = 1
	mgr.mu.Unlock()
	defer func() {
		mgr.mu.Lock()
		delete(mgr.activeLifecycle, repoRoot)
		mgr.mu.Unlock()
	}()

	_, err = mgr.ReadContainerFile(context.Background(), proj, "/tmp/demo.png", 1024)
	if err == nil || !strings.Contains(err.Error(), "lifecycle operation") {
		t.Fatalf("expected ReadContainerFile to be rejected while lifecycle operation is active, got: %v", err)
	}
}
