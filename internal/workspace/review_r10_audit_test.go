package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenOrCreateNoSymlinkParentRoot_RejectsInRootSymlink(t *testing.T) {
	base := t.TempDir()
	gitDir := filepath.Join(base, ".git")
	if err := os.MkdirAll(filepath.Join(gitDir, "hooks"), 0o755); err != nil {
		t.Fatalf("mkdir .git/hooks: %v", err)
	}
	symlinkPath := filepath.Join(base, "sub")
	if err := os.Symlink(gitDir, symlinkPath); err != nil {
		t.Skipf("symlink not supported in this environment: %v", err)
	}

	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// Direct symlink segment must be rejected.
	if _, cleanup, err := openOrCreateNoSymlinkParentRoot(root, "sub"); err == nil {
		cleanup()
		t.Fatalf("expected symlink parent segment 'sub' to be rejected")
	} else if !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink error, got %v", err)
	}

	// Nested path traversing through an in-root symlink must also be rejected.
	if _, cleanup, err := openOrCreateNoSymlinkParentRoot(root, filepath.Join("sub", "hooks")); err == nil {
		cleanup()
		t.Fatalf("expected nested path through symlink 'sub/hooks' to be rejected")
	}

	// Legitimate nested non-symlink path must be created and pinned.
	parentRoot, cleanup, err := openOrCreateNoSymlinkParentRoot(root, filepath.Join("assets", "sprites", "hero"))
	if err != nil {
		t.Fatalf("expected legitimate nested path to succeed, got %v", err)
	}
	defer cleanup()

	f, err := parentRoot.Create("idle.png")
	if err != nil {
		t.Fatalf("create file in pinned parentRoot: %v", err)
	}
	_, _ = f.WriteString("ok")
	_ = f.Close()

	got, err := os.ReadFile(filepath.Join(base, "assets", "sprites", "hero", "idle.png"))
	if err != nil || string(got) != "ok" {
		t.Fatalf("expected file written at assets/sprites/hero/idle.png, got (%q, %v)", string(got), err)
	}
}
