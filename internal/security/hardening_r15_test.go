package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateRepoGitConfig_BlocksEscapingGitfileAndSymlink_R15(t *testing.T) {
	base := t.TempDir()
	repoA := filepath.Join(base, "repoA")
	repoB := filepath.Join(base, "repoB")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatalf("mkdir repoA: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(repoB, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir repoB/.git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoB, ".git", "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o600); err != nil {
		t.Fatalf("write repoB config: %v", err)
	}

	// 1. Sibling repo gitfile pointer: repoA/.git -> gitdir: ../repoB/.git
	if err := os.WriteFile(filepath.Join(repoA, ".git"), []byte("gitdir: ../repoB/.git\n"), 0o600); err != nil {
		t.Fatalf("write repoA/.git: %v", err)
	}
	if err := ValidateRepoGitConfig(repoA); err == nil {
		t.Fatal("expected sibling-repo .git gitdir pointer to be rejected")
	}

	// 2. Symlinked .git directory pointing to repoB/.git
	repoSym := filepath.Join(base, "repoSym")
	if err := os.MkdirAll(repoSym, 0o755); err != nil {
		t.Fatalf("mkdir repoSym: %v", err)
	}
	if err := os.Symlink(filepath.Join(repoB, ".git"), filepath.Join(repoSym, ".git")); err != nil {
		t.Fatalf("symlink .git: %v", err)
	}
	if err := ValidateRepoGitConfig(repoSym); err == nil {
		t.Fatal("expected symlinked .git directory to be rejected")
	}

	// 3. Legitimate isolated review worktree under <repoB>/.workspace-mcp-review/wt1 -> <repoB>/.git/worktrees/wt1
	wtGitDir := filepath.Join(repoB, ".git", "worktrees", "wt1")
	wtDir := filepath.Join(repoB, ReviewWorktreeDirName, "wt1")
	if err := os.MkdirAll(wtGitDir, 0o755); err != nil {
		t.Fatalf("mkdir wtGitDir: %v", err)
	}
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatalf("mkdir wtDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wtGitDir, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatalf("write commondir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wtDir, ".git"), []byte("gitdir: "+wtGitDir+"\n"), 0o600); err != nil {
		t.Fatalf("write wt .git: %v", err)
	}
	if err := ValidateRepoGitConfig(wtDir); err != nil {
		t.Fatalf("expected managed review worktree to be allowed, got: %v", err)
	}
}

func TestSafeGitArgs_IncludesDiffExternalParity_R15(t *testing.T) {
	args := SafeGitArgs(true)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "-c diff.external=false") {
		t.Fatalf("expected SafeGitArgs to include -c diff.external=false, got: %v", args)
	}
}
