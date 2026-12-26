package workspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestSharedAssetsInboxPrefixAvoidsInboxShadowingR19(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	inboxDir := t.TempDir()
	outboxDir := t.TempDir()
	realNested := filepath.Join(inboxDir, "inbox", "nested.txt")
	if err := os.MkdirAll(filepath.Dir(realNested), 0o755); err != nil {
		t.Fatalf("mkdir real inbox/inbox: %v", err)
	}
	if err := os.WriteFile(realNested, []byte("from-real-inbox-subdir"), 0o644); err != nil {
		t.Fatalf("write nested.txt: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	for _, subDir := range []string{"", "inbox", "inbox/inbox"} {
		res, err := svc.ListSharedAssets(inboxDir, outboxDir, subDir, 4, 100)
		if err != nil {
			t.Fatalf("ListSharedAssets(subDir=%q): %v", subDir, err)
		}
		found := false
		for _, e := range res.Entries {
			if e.Path == "inbox/inbox/nested.txt" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("ListSharedAssets(subDir=%q) did not emit disambiguated path inbox/inbox/nested.txt; entries=%+v", subDir, res.Entries)
		}
	}

	imp, err := svc.ImportAssetFromShared(inboxDir, outboxDir, "inbox/inbox/nested.txt", "github.com/acme/demo/dest/nested.txt", 1024*1024, true)
	if err != nil {
		t.Fatalf("ImportAssetFromShared(inbox/inbox/nested.txt): %v", err)
	}
	if imp.BytesCopied != int64(len("from-real-inbox-subdir")) {
		t.Fatalf("expected %d bytes copied, got %d", len("from-real-inbox-subdir"), imp.BytesCopied)
	}
	got, err := os.ReadFile(filepath.Join(repoRoot, "dest", "nested.txt"))
	if err != nil {
		t.Fatalf("read imported file: %v", err)
	}
	if string(got) != "from-real-inbox-subdir" {
		t.Fatalf("unexpected imported content: %q", string(got))
	}
}
