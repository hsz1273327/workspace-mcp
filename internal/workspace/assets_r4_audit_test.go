package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestAssetImportExport_RejectsWindowsADSAndTrailingDotSpace(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/assets-audit"
	repoDir := filepath.Join(root, filepath.FromSlash(proj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcInRepo := filepath.Join(repoDir, "sprite.png")
	if err := os.WriteFile(srcInRepo, []byte("pngdata"), 0o644); err != nil {
		t.Fatal(err)
	}

	sharedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(sharedDir, "hero.png"), []byte("pngdata"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	badNames := []string{
		"hero.png:stream",
		"hero.png.",
		"hero.png ",
		".env.",
		".git ",
		"sub./hero.png",
	}
	for _, bad := range badNames {
		if _, err := svc.ImportAsset(sharedDir, "hero.png", proj+"/"+bad, 1024*1024, true); err == nil {
			t.Fatalf("expected ImportAsset to reject ambiguous destination %q", bad)
		}
		if _, err := svc.ExportAsset(sharedDir, proj+"/sprite.png", bad, 1024*1024, true); err == nil {
			t.Fatalf("expected ExportAsset to reject ambiguous destination %q", bad)
		}
	}
}
