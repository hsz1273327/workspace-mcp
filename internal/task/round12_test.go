package task

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRound12_ControlCLIFilePathSymlinksAndFlags(t *testing.T) {
	repo := t.TempDir()
	// Create a normal file inside repo.
	docsDir := filepath.Join(repo, "docs")
	if err := os.MkdirAll(docsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(docsDir, "notes.md"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Create a symlink file pointing outside repo.
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "leak")); err != nil {
		t.Fatal(err)
	}
	// Create a symlink parent directory pointing outside repo.
	if err := os.Symlink("/etc", filepath.Join(repo, "sub")); err != nil {
		t.Fatal(err)
	}

	blocked := []struct {
		cli  string
		args []string
	}{
		// Symlink targets & symlink parent dirs
		{cli: "gh", args: []string{"issue", "create", "--body-file", "leak"}},
		{cli: "git", args: []string{"commit", "-F", "leak"}},
		{cli: "git", args: []string{"commit", "-Fleak"}},
		{cli: "gh", args: []string{"release", "create", "v1.0", "leak"}},
		{cli: "gh", args: []string{"gist", "create", "leak"}},
		{cli: "gh", args: []string{"api", "--field", "key=@leak"}},
		{cli: "gh", args: []string{"issue", "create", "--body-file", "sub/passwd"}},
		// Previously uncovered flags / positionals
		{cli: "gh", args: []string{"release", "create", "v1.0", "--notes-file=/etc/passwd"}},
		{cli: "gh", args: []string{"api", "--field", "key=@/etc/passwd"}},
		{cli: "gh", args: []string{"gist", "create", "/etc/passwd"}},
		{cli: "gh", args: []string{"gist", "edit", "abc123", "/etc/passwd"}},
		{cli: "gh", args: []string{"release", "create", "-R", "owner/repo", "v1.0", "/etc/passwd"}},
		{cli: "gh", args: []string{"repo", "clone", "-R", "owner/repo", "other/repo", "/tmp/out"}},
	}
	for _, tc := range blocked {
		if err := validateCLIFilePathFlagsInDir(tc.cli, tc.args, repo); err == nil {
			t.Errorf("expected validateCLIFilePathFlagsInDir(%q, %v) to fail", tc.cli, tc.args)
		}
	}

	allowed := []struct {
		cli  string
		args []string
	}{
		{cli: "gh", args: []string{"issue", "create", "--body-file", "docs/notes.md"}},
		{cli: "gh", args: []string{"release", "create", "v1.0", "--notes-file=docs/notes.md"}},
		{cli: "gh", args: []string{"api", "--field", "title=hello"}},
		{cli: "gh", args: []string{"gist", "create", "docs/notes.md"}},
		{cli: "git", args: []string{"commit", "-F", "docs/notes.md"}},
		{cli: "gh", args: []string{"issue", "create", "--body-file", "-"}},
	}
	for _, tc := range allowed {
		if err := validateCLIFilePathFlagsInDir(tc.cli, tc.args, repo); err != nil {
			t.Errorf("expected validateCLIFilePathFlagsInDir(%q, %v) to succeed, got: %v", tc.cli, tc.args, err)
		}
	}
}

func TestRound12_GHRepoCloneDoubleDashBlocked(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())
	blocked := [][]string{
		{"repo", "clone", "owner/repo", "dest", "--", "--separate-git-dir=/tmp/outside"},
		{"repo", "clone", "owner/repo", "--", "--upload-pack=/bin/sh"},
		{"repo", "clone", "owner/repo", "--", "--config=core.sshCommand=id"},
		{"repo", "clone", "owner/repo", "--", "--template=/tmp/tpl"},
		{"auth", "status", "--", "--show-token"},
	}
	for _, args := range blocked {
		if err := pol.validateGHArgsInDir(args, ""); err == nil {
			t.Errorf("expected validateGHArgsInDir(%v) to fail", args)
		}
	}
	if err := pol.validateGHArgsInDir([]string{"repo", "clone", "owner/repo", "dest"}, ""); err != nil {
		t.Errorf("expected normal gh repo clone to succeed, got: %v", err)
	}
}
