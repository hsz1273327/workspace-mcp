package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestImportAsset_RejectsCrossRepoTraversalDest_R26(t *testing.T) {
	root := t.TempDir()
	for _, repo := range []string{"repo-a", "repo-b"} {
		if err := os.MkdirAll(filepath.Join(root, "github.com", "org", repo), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	inbox := t.TempDir()
	if err := os.WriteFile(filepath.Join(inbox, "logo.png"), []byte("pngdata"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	if _, err := svc.ImportAsset(inbox, "logo.png", "github.com/org/repo-a/../repo-b/assets/logo.png", 1024, true); err == nil {
		t.Fatal("expected ImportAsset to reject cross-repo traversal destination")
	}
}
