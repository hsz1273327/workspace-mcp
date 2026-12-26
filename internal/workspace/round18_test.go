package workspace

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSearchCodeBlocksGitAndDependencySubdirs(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "alpha")
	for _, rel := range []string{
		".git/config",
		".git/hooks/pre-commit",
		".git/objects/info/packs",
		"node_modules/pkg/index.js",
		"vendor/mod/v.go",
		".venv/bin/activate",
		"src/app.go",
	} {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("SECRET_SENTINEL_R18\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/org/alpha"}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	// Explicitly targeting .git or skipped dependency subdirectories must return zero matches.
	for _, dir := range []string{
		"github.com/org/alpha/.git",
		"github.com/org/alpha/.git/hooks",
		"github.com/org/alpha/.git/objects",
		"github.com/org/alpha/node_modules/pkg",
		"github.com/org/alpha/vendor/mod",
		"github.com/org/alpha/.venv/bin",
	} {
		matches, err := svc.SearchCodeContext(context.Background(), dir, "SECRET_SENTINEL_R18", 50)
		if err != nil {
			t.Fatalf("SearchCodeContext(%q): %v", dir, err)
		}
		if len(matches) != 0 {
			t.Errorf("expected 0 matches for %q, got %+v", dir, matches)
		}
		// Also verify builtin fallback directly.
		resolved, err := guard.ResolveDir(dir)
		if err != nil {
			t.Fatalf("ResolveDir(%q): %v", dir, err)
		}
		builtinMatches, err := svc.searchCodeBuiltin(context.Background(), resolved, regexp.MustCompile("SECRET_SENTINEL_R18"), 50)
		if err != nil {
			t.Fatalf("searchCodeBuiltin(%q): %v", dir, err)
		}
		if len(builtinMatches) != 0 {
			t.Errorf("expected 0 builtin matches for %q, got %+v", dir, builtinMatches)
		}
	}

	// Normal repo search still finds src/app.go and nothing inside .git or skipped dirs.
	matches, err := svc.SearchCodeContext(context.Background(), "github.com/org/alpha", "SECRET_SENTINEL_R18", 50)
	if err != nil {
		t.Fatalf("SearchCodeContext(repo): %v", err)
	}
	if len(matches) != 1 || matches[0].File != "github.com/org/alpha/src/app.go" {
		t.Fatalf("expected only src/app.go match, got %+v", matches)
	}
}
