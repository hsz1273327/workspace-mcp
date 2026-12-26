package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestIsSkippedRepoDirNameCaseInsensitiveR23(t *testing.T) {
	for _, name := range []string{".git", ".GIT", ".Git", "node_modules", "NODE_MODULES", "Node_Modules", "vendor", "Vendor", "VENDOR", ".venv", ".VENV", ".Venv"} {
		if !isSkippedRepoDirName(name) {
			t.Fatalf("isSkippedRepoDirName(%q) = false, want true", name)
		}
	}
	for _, name := range []string{"src", "internal", "docs", "git", "vendors"} {
		if isSkippedRepoDirName(name) {
			t.Fatalf("isSkippedRepoDirName(%q) = true, want false", name)
		}
	}
}

func TestSearchCodeSkipsCaseVariantDirectoriesR23(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/r23skip"
	repoDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	for _, dir := range []string{"NODE_MODULES", "Vendor", ".VENV", "src"} {
		if err := os.MkdirAll(filepath.Join(repoDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, dir, "sample.txt"), []byte("NEEDLE_R23\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	matches, err := svc.SearchCode(proj, "NEEDLE_R23", 20)
	if err != nil {
		t.Fatalf("SearchCode: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("SearchCode returned %d matches, want 1 (only src/sample.txt): %+v", len(matches), matches)
	}
	if filepath.Base(filepath.Dir(matches[0].File)) != "src" {
		t.Fatalf("unexpected match file %q, want under src/", matches[0].File)
	}
}
