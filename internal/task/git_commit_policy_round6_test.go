package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitCommitPolicyInspectsStagedIndexNotWorktree(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	runGit("init", "-b", "feature/index-check")
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	// Initial valid bilingual commit.
	write("README.md", "[中文](README.zh-CN.md)\n# Hello\n")
	write("README.zh-CN.md", "[English](README.md)\n# 你好\n")
	runGit("add", "README.md", "README.zh-CN.md")
	runGit("commit", "-m", "init")

	policy := GitCommitPolicy{Enabled: true}

	// Case 1: Stage broken link in README.md + README.zh-CN.md, then fix ONLY working tree without re-staging.
	// Gate must inspect staged index and BLOCK the commit.
	write("README.md", "[中文](MISSING.md)\n# Broken staged\n")
	write("README.zh-CN.md", "[English](README.md)\n# 你好 v2\n")
	runGit("add", "README.md", "README.zh-CN.md")
	// Fix working tree only (not staged).
	write("README.md", "[中文](README.zh-CN.md)\n# Fixed in worktree only\n")

	err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/org/repo", []string{"commit", "-m", "docs: update"}, os.Environ(), policy)
	if err == nil || !strings.Contains(err.Error(), "MISSING.md") {
		t.Fatalf("expected staged broken link to be blocked even when worktree is fixed, got: %v", err)
	}

	// Case 2: Stage fixed README.md + README.zh-CN.md, then break ONLY working tree without staging.
	// Gate must inspect staged index and ALLOW the commit.
	runGit("add", "README.md")
	write("README.md", "[中文](WORKTREE_ONLY_BROKEN.md)\n# Broken in worktree only\n")

	err = evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/org/repo", []string{"commit", "-m", "docs: update"}, os.Environ(), policy)
	if err != nil {
		t.Fatalf("expected valid staged content to pass even when worktree is broken, got: %v", err)
	}

	// Case 3: Stage docs/guide.md linking to untracked docs/guide.zh-CN.md (present only in worktree, not in index).
	// Gate must BLOCK because docs/guide.zh-CN.md does not exist in the Git index.
	runGit("reset", "--hard", "HEAD")
	write("docs/guide.md", "[中文](guide.zh-CN.md)\n# Guide\n")
	write("docs/guide.zh-CN.md", "[English](guide.md)\n# 指南\n")
	runGit("add", "docs/guide.md") // deliberately leave docs/guide.zh-CN.md untracked

	err = evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/org/repo", []string{"commit", "-m", "docs: add guide"}, os.Environ(), policy)
	if err == nil || !strings.Contains(err.Error(), "guide.zh-CN.md") {
		t.Fatalf("expected link to untracked sibling to be blocked, got: %v", err)
	}
}
