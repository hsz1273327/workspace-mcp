package task

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestShellGuard_DoubleDashRcAndCmdSubstInShellScript_R16(t *testing.T) {
	blocked := []string{
		`bash -c -- 'gh auth token'`,
		`sh -c -- 'tea login list'`,
		`bash --rc /tmp/rc -c 'gh auth token'`,
		`bash -c "$(printf gh) auth token"`,
		`sh -c "$(echo tea) login"`,
	}
	for _, cmd := range blocked {
		if _, ok := detectForbiddenShellCLI(cmd); !ok {
			t.Fatalf("expected shell_guard to block %q", cmd)
		}
	}

	allowed := []string{
		`bash -c -- 'echo hello'`,
		`bash --rc /tmp/rc -c 'go version'`,
		`bash -c 'echo hello'`,
	}
	for _, cmd := range allowed {
		if fb, ok := detectForbiddenShellCLI(cmd); ok {
			t.Fatalf("expected shell_guard to allow %q, got forbidden=%q", cmd, fb)
		}
	}
}

func TestAcquireImplicitLifecycle_NoDataRaceWithRunningBGTask_R16(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/bg-race"
	repoRoot := filepath.Join(wsRoot, filepath.FromSlash(proj))
	dcDir := filepath.Join(repoRoot, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatalf("mkdir .devcontainer: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatalf("write devcontainer.json: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, "nonexistent-devcontainer-cli")
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, router, outProc, Limits{})

	// Inject a synthetic background task whose status transitions concurrently under bt.mu
	// while acquireImplicitLifecycle scans m.tasks under m.mu.
	bt := &bgTask{
		repoRoot: repoRoot,
		info: BGTaskInfo{
			ID:     "bg-race-1",
			Status: BGStatusRunning,
		},
	}
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for range 100 {
			bt.mu.Lock()
			if bt.info.Status == BGStatusRunning {
				bt.info.Status = BGStatusCompleted
			} else {
				bt.info.Status = BGStatusRunning
			}
			bt.mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		for range 100 {
			release, acqErr := mgr.acquireImplicitLifecycle(repoRoot, 0, 0, "")
			if acqErr == nil && release != nil {
				release()
			}
		}
	}()
	wg.Wait()

	// Ensure when BGStatusRunning is set, acquireImplicitLifecycle rejects it.
	bt.mu.Lock()
	bt.info.Status = BGStatusRunning
	bt.mu.Unlock()
	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil {
		t.Fatal("expected RunBash implicit lifecycle acquisition to fail while BG task is running")
	}
}
