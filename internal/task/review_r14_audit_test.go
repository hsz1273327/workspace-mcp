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

func TestR14_RemoveOrphanReviewWorktreeRejectsBucketAndPinsNestedRemoval(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	wsRoot := t.TempDir()
	reviewBase := filepath.Join(wsRoot, security.ReviewWorktreeDirName)
	bucketDir := filepath.Join(reviewBase, "ws_demo_abcdef")
	activeWT := filepath.Join(bucketDir, "rev-active-1")
	orphanWT := filepath.Join(bucketDir, "rev-orphan-2")
	for _, d := range []string{activeWT, orphanWT} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	m := &Manager{guard: guard}

	// Direct removal of a single-segment ws_* project bucket must be rejected.
	if err := m.removeOrphanReviewWorktree(context.Background(), bucketDir); err == nil {
		t.Fatal("expected removeOrphanReviewWorktree to reject single-segment ws_* project bucket")
	}
	if _, err := os.Stat(activeWT); err != nil {
		t.Fatalf("active worktree inside bucket should remain intact: %v", err)
	}

	// Removing the specific nested orphan rev-* worktree through the pinned bucket must succeed.
	if err := m.removeOrphanReviewWorktree(context.Background(), orphanWT); err != nil {
		t.Fatalf("removeOrphanReviewWorktree nested orphan: %v", err)
	}
	if _, err := os.Stat(orphanWT); !os.IsNotExist(err) {
		t.Fatalf("expected nested orphan to be removed, stat err=%v", err)
	}
	if _, err := os.Stat(activeWT); err != nil {
		t.Fatalf("sibling active worktree should remain intact: %v", err)
	}

	// Symlinked project bucket must be rejected.
	extDir := t.TempDir()
	extVictim := filepath.Join(extDir, "rev-ext")
	if err := os.MkdirAll(extVictim, 0o755); err != nil {
		t.Fatalf("mkdir extVictim: %v", err)
	}
	symBucket := filepath.Join(reviewBase, "ws_sym_123456")
	if err := os.Symlink(extDir, symBucket); err != nil {
		t.Fatalf("symlink bucket: %v", err)
	}
	if err := m.removeOrphanReviewWorktree(context.Background(), filepath.Join(symBucket, "rev-ext")); err == nil {
		t.Fatal("expected removeOrphanReviewWorktree to reject symlinked project bucket")
	}
	if _, err := os.Stat(extVictim); err != nil {
		t.Fatalf("external victim should remain intact: %v", err)
	}
}
