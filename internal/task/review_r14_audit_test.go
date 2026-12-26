package task

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
)

func TestR14_FindAndRemoveOrphanReviewWorktreesRejectsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}

	t.Run("symlinked_review_base", func(t *testing.T) {
		wsRoot := t.TempDir()
		extDir := t.TempDir()
		extVictim := filepath.Join(extDir, "rev-victim")
		if err := os.MkdirAll(extVictim, 0o755); err != nil {
			t.Fatalf("mkdir extVictim: %v", err)
		}
		extSentinel := filepath.Join(extVictim, "keep.txt")
		if err := os.WriteFile(extSentinel, []byte("keep\n"), 0o644); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		linkBase := filepath.Join(wsRoot, subagent.ReviewWorktreeDirName)
		if err := os.Symlink(extDir, linkBase); err != nil {
			t.Fatalf("symlink review base: %v", err)
		}

		guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
		if err != nil {
			t.Fatalf("NewPathGuard: %v", err)
		}
		m := &Manager{guard: guard}

		orphans, skipped := m.findOrphanReviewWorktrees()
		if len(orphans) != 0 || skipped != 0 {
			t.Fatalf("expected symlinked review base to yield 0 orphans, got orphans=%v skipped=%d", orphans, skipped)
		}
		if err := m.removeOrphanReviewWorktree(context.Background(), filepath.Join(linkBase, "rev-victim")); err == nil {
			t.Fatal("expected removeOrphanReviewWorktree to reject symlinked review base")
		}
		if _, err := os.Stat(extSentinel); err != nil {
			t.Fatalf("external sentinel file was removed: %v", err)
		}
	})

	t.Run("symlinked_child_worktree", func(t *testing.T) {
		wsRoot := t.TempDir()
		extDir := t.TempDir()
		extSentinel := filepath.Join(extDir, "keep.txt")
		if err := os.WriteFile(extSentinel, []byte("keep\n"), 0o644); err != nil {
			t.Fatalf("write sentinel: %v", err)
		}
		reviewBase := filepath.Join(wsRoot, subagent.ReviewWorktreeDirName)
		if err := os.MkdirAll(reviewBase, 0o755); err != nil {
			t.Fatalf("mkdir reviewBase: %v", err)
		}
		childLink := filepath.Join(reviewBase, "rev-link")
		if err := os.Symlink(extDir, childLink); err != nil {
			t.Fatalf("symlink childLink: %v", err)
		}

		guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
		if err != nil {
			t.Fatalf("NewPathGuard: %v", err)
		}
		m := &Manager{guard: guard}

		orphans, _ := m.findOrphanReviewWorktrees()
		if len(orphans) != 0 {
			t.Fatalf("expected symlinked child entry to be skipped, got orphans=%v", orphans)
		}
		if err := m.removeOrphanReviewWorktree(context.Background(), childLink); err == nil {
			t.Fatal("expected removeOrphanReviewWorktree to reject symlinked child worktree")
		}
		if _, err := os.Stat(extSentinel); err != nil {
			t.Fatalf("external sentinel file was removed: %v", err)
		}
	})
}
