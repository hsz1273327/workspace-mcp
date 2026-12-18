package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestRound30_GitCommitPolicyRejectsNestedRepo(t *testing.T) {
	outer := t.TempDir()
	runGit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
		}
	}
	runGit(outer, "init", "-b", "feature/outer")
	if err := os.WriteFile(filepath.Join(outer, "README.md"), []byte("outer\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(outer, "add", "README.md")
	runGit(outer, "commit", "-m", "init outer")

	nested := filepath.Join(outer, "subrepo")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(nested, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(nested, "app.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(nested, "add", "app.go")

	policy := GitCommitPolicy{
		Enabled:               true,
		AllowedBranchPrefixes: []string{"feature/"},
	}
	err := evaluateGitCommitPolicyStatic(context.Background(), outer, nested, "github.com/o/r", []string{"commit", "-m", "nested"}, os.Environ(), policy)
	if err == nil || !strings.Contains(err.Error(), "nested git repository") {
		t.Fatalf("expected nested git repository error, got: %v", err)
	}
}

func TestRound30_GitCommitPolicyReusedMessageAndTemplate(t *testing.T) {
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "feature/msg")
	if err := os.MkdirAll(filepath.Join(repo, "internal", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "config", "a.go"), []byte("package config\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "internal/config/a.go")
	runGit("commit", "-m", "base commit\n\nDocs-Reviewed: no-change")

	// Stage another public-surface change without docs.
	if err := os.WriteFile(filepath.Join(repo, "internal", "config", "a.go"), []byte("package config\n// v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "internal/config/a.go")

	policy := GitCommitPolicy{
		Enabled:            true,
		PublicSurfaceGlobs: []string{"internal/config/**"},
		DocGlobs:           []string{"README.md"},
	}

	// Reusing HEAD message containing Docs-Reviewed: no-change should pass.
	if err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/o/r", []string{"commit", "-C", "HEAD"}, os.Environ(), policy); err != nil {
		t.Fatalf("expected commit -C HEAD with Docs-Reviewed trailer to pass, got: %v", err)
	}

	// Using -t template file containing Docs-Reviewed: no-change should pass.
	if err := os.WriteFile(filepath.Join(repo, "commit_tpl.txt"), []byte("chore: update\n\nDocs-Reviewed: no-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/o/r", []string{"commit", "-t", "commit_tpl.txt"}, os.Environ(), policy); err != nil {
		t.Fatalf("expected commit -t template with Docs-Reviewed trailer to pass, got: %v", err)
	}

	// Git ignores -t when -m is also passed; template trailer must NOT bypass the gate.
	if err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/o/r", []string{"commit", "-t", "commit_tpl.txt", "-m", "chore: no trailer"}, os.Environ(), policy); err == nil {
		t.Fatalf("expected commit -t <trailer-tpl> -m <no-trailer> to be blocked")
	}

	// --cleanup=scissors truncates everything after the scissors line.
	scissorsMsg := "chore: update\n# ------------------------ >8 ------------------------\nDocs-Reviewed: no-change\n"
	if err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/o/r", []string{"commit", "--cleanup=scissors", "-m", scissorsMsg}, os.Environ(), policy); err == nil {
		t.Fatalf("expected commit with trailer only after scissors cut line to be blocked")
	}

	// Bundled short options (-am, -aC) must be parsed properly.
	if err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/o/r", []string{"commit", "-am", "chore: update\n\nDocs-Reviewed: no-change"}, os.Environ(), policy); err != nil {
		t.Fatalf("expected commit -am with Docs-Reviewed trailer to pass, got: %v", err)
	}
	if err := evaluateGitCommitPolicyStatic(context.Background(), repo, repo, "github.com/o/r", []string{"commit", "-aC", "HEAD"}, os.Environ(), policy); err != nil {
		t.Fatalf("expected commit -aC HEAD with Docs-Reviewed trailer to pass, got: %v", err)
	}
}
