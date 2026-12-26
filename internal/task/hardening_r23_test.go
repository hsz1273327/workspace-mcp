//go:build unix

package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestWatchBGTaskUnpinnedWaitBeforeReapMarksBeforeReapBeforeWaitR23(t *testing.T) {
	origPin := pinProcessGroupFn
	origWait := waitBeforeReapFn
	pinProcessGroupFn = func(*exec.Cmd) *procutil.ProcessGroupPin { return nil }
	waitBeforeReapFn = func(cmd *exec.Cmd) bool { return procutil.WaitBeforeReap(cmd) }
	t.Cleanup(func() {
		pinProcessGroupFn = origPin
		waitBeforeReapFn = origWait
	})

	wsRoot := t.TempDir()
	proj := "github.com/org/r23"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{})
	defer mgr.Shutdown()

	prepReaped := &procutil.ReapGuard{}
	var rawGroupKillCalls atomic.Int32
	var beforeReapCalls atomic.Int32
	var postBeforeReapGroupKills atomic.Int32
	var customCancel func()

	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         BGTaskKindExternal,
		Project:      proj,
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "r23-unpinned-wait-before-reap",
		Timeout:      5 * time.Second,
		Prepare: func(_ context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.Command("sh", "-c", "sleep 0.05")
			cmd.Dir = repoDir
			procutil.ConfigureManagedProcessGroup(cmd)
			// Non-sync.Once cancel closure mirroring subagent direct-mode PreparedCommand.Cancel.
			customCancel = func() {
				prepReaped.DoIfNotReaped(func() {
					rawGroupKillCalls.Add(1)
					if beforeReapCalls.Load() > 0 {
						postBeforeReapGroupKills.Add(1)
					}
				})
			}
			return cmd, customCancel, nil
		},
		BeforeReap: func() {
			beforeReapCalls.Add(1)
			prepReaped.MarkReaped()
		},
		OnReaped: func() {
			prepReaped.MarkReaped()
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	// Invoking customCancel again after completion must not fire DoIfNotReaped.
	customCancel()
	if got := beforeReapCalls.Load(); got != 1 {
		t.Fatalf("expected BeforeReap called once in unpinned WaitBeforeReap path, got %d", got)
	}
	if got := postBeforeReapGroupKills.Load(); got != 0 {
		t.Fatalf("expected 0 raw PGID kills after BeforeReap marked guard reaped, got %d", got)
	}
	if got := rawGroupKillCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 pre-reap PGID kill while leader was zombie, got %d", got)
	}
}
