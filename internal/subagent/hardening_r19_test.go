package subagent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestPrepareReviewFetchFullPullRefR19(t *testing.T) {
	wsRoot := t.TempDir()
	originBare := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(originBare, 0o755); err != nil {
		t.Fatalf("mkdir origin: %v", err)
	}
	runGitTest(t, originBare, "init", "--bare", "-b", "main")

	seedDir := filepath.Join(t.TempDir(), "seed")
	if err := os.MkdirAll(seedDir, 0o755); err != nil {
		t.Fatalf("mkdir seed: %v", err)
	}
	runGitTest(t, seedDir, "init", "-b", "main")
	runGitTest(t, seedDir, "remote", "add", "origin", originBare)
	if err := os.WriteFile(filepath.Join(seedDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	runGitTest(t, seedDir, "add", ".")
	runGitTest(t, seedDir, "commit", "-m", "base commit")
	runGitTest(t, seedDir, "push", "origin", "main")

	// Create a PR commit pushed only to refs/pull/123/head (not a branch on origin).
	runGitTest(t, seedDir, "checkout", "-b", "pr-branch")
	if err := os.WriteFile(filepath.Join(seedDir, "feature.go"), []byte("package main\n// pr 123\n"), 0o644); err != nil {
		t.Fatalf("write feature.go: %v", err)
	}
	runGitTest(t, seedDir, "add", ".")
	runGitTest(t, seedDir, "commit", "-m", "pr 123 commit")
	runGitTest(t, seedDir, "push", "origin", "HEAD:refs/pull/123/head")
	runGitTest(t, originBare, "update-server-info")

	srv := httptest.NewServer(http.FileServer(http.Dir(originBare)))
	defer srv.Close()

	// Clone into workspace repo (does NOT have refs/pull/123/head locally).
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(filepath.Dir(repoRoot), 0o755); err != nil {
		t.Fatalf("mkdir repo parent: %v", err)
	}
	runGitTest(t, filepath.Dir(repoRoot), "clone", srv.URL, repoRoot)

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "pi",
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "diff",
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
		BaseRef:  "refs/heads/main",
		HeadRef:  "refs/pull/123/head",
		Fetch:    true,
	})
	if err != nil {
		t.Fatalf("PrepareReview(refs/pull/123/head) failed: %v", err)
	}
	defer prep.Cleanup()

	if !prep.Isolated {
		t.Fatal("expected isolated worktree for refs/pull/123/head")
	}
	data, err := os.ReadFile(filepath.Join(prep.ReviewWorkDir, "feature.go"))
	if err != nil {
		t.Fatalf("expected feature.go from refs/pull/123/head in isolated worktree: %v", err)
	}
	if string(data) != "package main\n// pr 123\n" {
		t.Fatalf("unexpected feature.go content: %q", string(data))
	}
}
