package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestStartExternalBGRejectsDuringActiveLifecycleR19(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, nil, Limits{
		MaxBGTasks:       4,
		DefaultBGTimeout: 30 * time.Second,
		MaxBGTimeout:     60 * time.Second,
	})

	mgr.mu.Lock()
	mgr.activeLifecycle[repoRoot] = 1
	mgr.mu.Unlock()

	prepared := false
	_, err = mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      "github.com/acme/demo",
		RepoRoot:     repoRoot,
		WorkDir:      repoRoot,
		CommandLabel: "test-external",
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			prepared = true
			return exec.CommandContext(ctx, "true"), nil, nil
		},
	})
	if err == nil {
		t.Fatal("expected StartExternalBG to fail while activeLifecycle is held")
	}
	if !strings.Contains(err.Error(), "Dev Container lifecycle operation is in progress") {
		t.Fatalf("unexpected error: %v", err)
	}
	if prepared {
		t.Fatal("expected Prepare callback not to run when lifecycle guard rejects")
	}
}
