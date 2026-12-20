//go:build unix

package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIsSameAsGitConfigFDMatchesConfigWorktree(t *testing.T) {
	dir := t.TempDir()
	gitDir := filepath.Join(dir, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgWorktree := filepath.Join(gitDir, "config.worktree")
	if err := os.WriteFile(cfgWorktree, []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(cfgWorktree)
	if err != nil {
		t.Fatal(err)
	}

	safeRoot, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()

	if !isSameAsGitConfigFD(safeRoot.dirfd, info) {
		t.Fatalf("expected isSameAsGitConfigFD to match .git/config.worktree")
	}
}
