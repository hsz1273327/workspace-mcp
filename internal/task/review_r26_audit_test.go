package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestCheckBilingualDocsOnRef_IgnoresUntrackedWorkingTreeSibling_R26(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}

	runGit("init")
	// Commit README.md with a broken relative link to README.zh-CN.md (which is NOT committed in HEAD).
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("[中文](README.zh-CN.md)\n# Title\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "add README.md without sibling")

	// Create an UNTRACKED README.zh-CN.md in the working tree; HEAD still lacks it.
	if err := os.WriteFile(filepath.Join(repo, "README.zh-CN.md"), []byte("[English](README.md)\n# 标题\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	requireTrue := true
	policy := GitCommitPolicy{
		Enabled:                true,
		RequireBilingualParity: &requireTrue,
		CheckBilingualLinks:    &requireTrue,
	}
	cmdEnv := security.SetEnvPairs(security.StripAmbientGitRepoEnv(os.Environ()), security.SafeGitEnvPairs())
	// Checking HEAD must fail because README.zh-CN.md does not exist in HEAD,
	// even though an untracked sibling exists in the working tree.
	if err := checkBilingualDocsOnRef(context.Background(), repo, repo, cmdEnv, "HEAD", []string{"README.md"}, policy, "github.com/org/repo"); err == nil {
		t.Fatal("expected checkBilingualDocsOnRef(HEAD) to reject broken link to untracked working-tree sibling")
	}
}
