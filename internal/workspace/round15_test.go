package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestListDirHonorsSkipAndHiddenRulesOnTargetDir(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "alpha")
	for _, rel := range []string{
		".git/config",
		".git/hooks/pre-commit",
		"node_modules/pkg/index.js",
		"vendor/mod/a.go",
		".venv/bin/python",
		".hidden/secret.txt",
		"src/main.go",
	} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("data\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	for _, skipped := range []string{
		"github.com/org/alpha/.git",
		"github.com/org/alpha/.git/hooks",
		"github.com/org/alpha/node_modules",
		"github.com/org/alpha/vendor",
		"github.com/org/alpha/.venv",
	} {
		res, err := svc.ListDir(skipped, 2, true, 100)
		if err != nil {
			t.Fatalf("ListDir(%q): %v", skipped, err)
		}
		if len(res.Entries) != 0 {
			t.Errorf("expected 0 entries for skipped dir %q, got %+v", skipped, res.Entries)
		}
	}

	hiddenRes, err := svc.ListDir("github.com/org/alpha/.hidden", 2, false, 100)
	if err != nil {
		t.Fatalf("ListDir(.hidden, includeHidden=false): %v", err)
	}
	if len(hiddenRes.Entries) != 0 {
		t.Errorf("expected 0 entries for .hidden when includeHidden=false, got %+v", hiddenRes.Entries)
	}

	hiddenShown, err := svc.ListDir("github.com/org/alpha/.hidden", 2, true, 100)
	if err != nil {
		t.Fatalf("ListDir(.hidden, includeHidden=true): %v", err)
	}
	if len(hiddenShown.Entries) != 1 || hiddenShown.Entries[0].Name != "secret.txt" {
		t.Errorf("expected [secret.txt] for .hidden when includeHidden=true, got %+v", hiddenShown.Entries)
	}

	rootRes, err := svc.ListDir("github.com/org/alpha", 2, false, 100)
	if err != nil {
		t.Fatalf("ListDir(repo root): %v", err)
	}
	if len(rootRes.Entries) != 2 {
		t.Errorf("expected 2 visible entries (src, src/main.go), got %+v", rootRes.Entries)
	}
}
