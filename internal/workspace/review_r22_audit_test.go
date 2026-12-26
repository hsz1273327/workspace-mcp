package workspace

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR22ListInboxRejectsAncestorSymlinkSwapTOCTOU(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink TOCTOU test requires POSIX symlink privileges")
	}
	baseDir := t.TempDir()
	wsRoot := filepath.Join(baseDir, "ws")
	inboxDir := filepath.Join(baseDir, "inbox")
	outsideDir := filepath.Join(baseDir, "outside")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatalf("mkdir wsRoot: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(inboxDir, "assets", "nested"), 0o755); err != nil {
		t.Fatalf("mkdir inbox nested: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inboxDir, "assets", "nested", "ok.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(outsideDir, "nested"), 0o755); err != nil {
		t.Fatalf("mkdir outside nested: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "nested", "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatalf("write secret.txt: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	afterInboxResolveDirHook = func() {
		assetsDir := filepath.Join(inboxDir, "assets")
		if err := os.RemoveAll(assetsDir); err != nil {
			t.Errorf("remove assetsDir: %v", err)
			return
		}
		if err := os.Symlink(outsideDir, assetsDir); err != nil {
			t.Errorf("symlink assetsDir -> outsideDir: %v", err)
		}
	}
	defer func() { afterInboxResolveDirHook = nil }()

	res, err := svc.ListInbox(inboxDir, "assets/nested", 2, 100)
	if err == nil {
		t.Fatalf("expected ListInbox to reject ancestor symlink swap, got entries: %+v", res.Entries)
	}
}

func TestR22ListInboxSubdirPreservesRelativePathsAndSizes(t *testing.T) {
	baseDir := t.TempDir()
	wsRoot := filepath.Join(baseDir, "ws")
	inboxDir := filepath.Join(baseDir, "inbox")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatalf("mkdir wsRoot: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(inboxDir, "assets", "nested"), 0o755); err != nil {
		t.Fatalf("mkdir inbox nested: %v", err)
	}
	payload := []byte("hello-pinned-inbox")
	if err := os.WriteFile(filepath.Join(inboxDir, "assets", "nested", "ok.txt"), payload, 0o644); err != nil {
		t.Fatalf("write ok.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inboxDir, "assets", "nested", ".hidden"), []byte("skip"), 0o644); err != nil {
		t.Fatalf("write .hidden: %v", err)
	}
	if err := os.WriteFile(filepath.Join(inboxDir, "assets", "nested", "sync.partial"), []byte("skip"), 0o644); err != nil {
		t.Fatalf("write sync.partial: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	res, err := svc.ListInbox(inboxDir, "assets", 3, 100)
	if err != nil {
		t.Fatalf("ListInbox: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("expected 2 entries (nested dir + ok.txt), got %d: %+v", len(res.Entries), res.Entries)
	}
	if res.Entries[0].Path != "assets/nested" || res.Entries[0].Type != "dir" {
		t.Fatalf("unexpected first entry: %+v", res.Entries[0])
	}
	if res.Entries[1].Path != "assets/nested/ok.txt" || res.Entries[1].Type != "file" || res.Entries[1].Size != int64(len(payload)) {
		t.Fatalf("unexpected second entry: %+v", res.Entries[1])
	}
}
