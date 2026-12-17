package subagent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestBuildScopedDockerRepoMountsConfinesWritablePaths(t *testing.T) {
	repoRoot := t.TempDir()
	for _, sub := range []string{".git", "docs", "node_modules", "src"} {
		if err := os.MkdirAll(filepath.Join(repoRoot, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Subdirectory role: repoRoot must be :ro and only docs overlaid :rw.
	args := buildScopedDockerRepoMounts(repoRoot, []string{"docs/**"})
	if !slices.Contains(args, repoRoot+":"+repoRoot+":ro") {
		t.Fatalf("expected repoRoot mounted :ro for subdir role, got: %v", args)
	}
	if slices.Contains(args, repoRoot+":"+repoRoot+":rw") {
		t.Fatalf("expected repoRoot NOT mounted :rw for subdir role, got: %v", args)
	}
	realDocs, err := filepath.EvalSymlinks(filepath.Join(repoRoot, "docs"))
	if err != nil {
		realDocs = filepath.Join(repoRoot, "docs")
	}
	if !slices.Contains(args, realDocs+":"+realDocs+":rw") {
		t.Fatalf("expected docs mounted :rw, got: %v", args)
	}

	// Root-level file glob: repoRoot is :rw, but .git and node_modules are overlaid :ro.
	rootArgs := buildScopedDockerRepoMounts(repoRoot, []string{"*.md"})
	if !slices.Contains(rootArgs, repoRoot+":"+repoRoot+":rw") {
		t.Fatalf("expected repoRoot mounted :rw for root-file glob, got: %v", rootArgs)
	}
	gitDir := filepath.Join(repoRoot, ".git")
	if !slices.Contains(rootArgs, gitDir+":"+gitDir+":ro") {
		t.Fatalf("expected .git overlaid :ro when repoRoot is :rw, got: %v", rootArgs)
	}
	nmDir := filepath.Join(repoRoot, "node_modules")
	if !slices.Contains(rootArgs, nmDir+":"+nmDir+":ro") {
		t.Fatalf("expected node_modules overlaid :ro when repoRoot is :rw, got: %v", rootArgs)
	}
}
