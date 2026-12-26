package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestPathGuardOpenRejectsGitMetadata(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "repo")
	for _, rel := range []string{
		".git/config",
		".git/hooks/pre-commit",
		".git/COMMIT_EDITMSG",
		"README.md",
	} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("content\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	alias := WorkspaceAlias("github.com/org/repo")

	for _, target := range []string{
		"github.com/org/repo/.git/config",
		alias + "/.git/config",
		alias + "/.git/hooks/pre-commit",
		alias + "/.git/COMMIT_EDITMSG",
	} {
		f, _, openErr := guard.Open(target)
		if f != nil {
			_ = f.Close()
		}
		if openErr == nil || !strings.Contains(openErr.Error(), ".git") {
			t.Errorf("expected PathGuard.Open(%q) to reject .git metadata, got err=%v", target, openErr)
		}
	}

	f, _, err := guard.Open(alias + "/README.md")
	if err != nil {
		t.Fatalf("expected README.md to open cleanly, got: %v", err)
	}
	_ = f.Close()
}
