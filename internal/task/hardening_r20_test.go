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

// TestWatchBGTaskWaitBeforeReapFallbackWithPidfdInvokesBeforeReapBeforeWaitR20 verifies
// that when WaitBeforeReap is unavailable on a pidfd-capable Linux host, BeforeReap still
// runs before cmd.Wait() / OnReaped, whereas unpinned Linux leaves bt.reaped unmarked until Wait().
func TestWatchBGTaskWaitBeforeReapFallbackWithPidfdInvokesBeforeReapBeforeWaitR20(t *testing.T) {
	origWait := waitBeforeReapFn
	waitBeforeReapFn = func(*exec.Cmd) bool { return false }
	t.Cleanup(func() {
		waitBeforeReapFn = origWait
	})

	wsRoot := t.TempDir()
	proj := "github.com/org/r20"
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

	var beforeCalls atomic.Int32
	var reapedCalls atomic.Int32
	var orderOK atomic.Bool

	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         BGTaskKindExternal,
		Project:      proj,
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "r20-before-reap",
		Timeout:      5 * time.Second,
		Prepare: func(_ context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.Command("sh", "-c", "sleep 0.05")
			cmd.Dir = repoDir
			procutil.ConfigureManagedProcessGroup(cmd)
			return cmd, func() {}, nil
		},
		BeforeReap: func() {
			beforeCalls.Add(1)
			if reapedCalls.Load() == 0 {
				orderOK.Store(true)
			}
		},
		OnReaped: func() {
			reapedCalls.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if procutil.OSProcessKillSafeAfterReap() {
		if got := beforeCalls.Load(); got != 1 {
			t.Fatalf("expected BeforeReap called once when pidfd post-reap kill is safe, got %d", got)
		}
		if !orderOK.Load() {
			t.Fatal("expected BeforeReap to execute before OnReaped")
		}
	}
	if got := reapedCalls.Load(); got != 1 {
		t.Fatalf("expected OnReaped called once after Wait, got %d", got)
	}
}

func TestWatchBGTaskUnpinnedFallbackSkipsEarlyBeforeReapWhenPidfdUnavailable(t *testing.T) {
	origPin := pinProcessGroupFn
	origWait := waitBeforeReapFn
	pinProcessGroupFn = func(*exec.Cmd) *procutil.ProcessGroupPin { return nil }
	waitBeforeReapFn = func(*exec.Cmd) bool { return false }
	t.Cleanup(func() {
		pinProcessGroupFn = origPin
		waitBeforeReapFn = origWait
	})

	wsRoot := t.TempDir()
	proj := "github.com/org/r20-unpinned"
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

	var beforeCalls atomic.Int32
	var reapedCalls atomic.Int32
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         BGTaskKindExternal,
		Project:      proj,
		RepoRoot:     repoDir,
		WorkDir:      repoDir,
		CommandLabel: "r20-unpinned-no-early-reap",
		Timeout:      5 * time.Second,
		Prepare: func(_ context.Context) (*exec.Cmd, func(), error) {
			cmd := exec.Command("sh", "-c", "sleep 0.05")
			cmd.Dir = repoDir
			procutil.ConfigureManagedProcessGroup(cmd)
			return cmd, func() {}, nil
		},
		BeforeReap: func() { beforeCalls.Add(1) },
		OnReaped:   func() { reapedCalls.Add(1) },
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}
	if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if got := beforeCalls.Load(); got != 0 {
		t.Fatalf("expected BeforeReap NOT called early on unpinned fallback, got %d", got)
	}
	if got := reapedCalls.Load(); got != 1 {
		t.Fatalf("expected OnReaped called once after Wait, got %d", got)
	}
}

func TestReadCommitMsgFileDoesNotTrimWhitespacePathR21(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "msg.txt"), []byte("docs: clean\n\nDocs-Reviewed: no-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := security.OpenSafeRoot(repo)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// A whitespace-padded path must NOT silently fall back to reading "msg.txt".
	if _, err := readCommitMsgFile(root, repo, repo, " msg.txt "); err == nil {
		t.Fatal("expected readCommitMsgFile to fail on nonexistent whitespace-padded path instead of trimming to msg.txt")
	}
	if got, err := readCommitMsgFile(root, repo, repo, "msg.txt"); err != nil || got == "" {
		t.Fatalf("expected exact msg.txt to succeed, got %q err=%v", got, err)
	}
}
