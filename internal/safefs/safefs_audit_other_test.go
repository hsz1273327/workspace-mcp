//go:build !unix

package safefs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNonUnixFailClosedSafeFS(t *testing.T) {
	tmp := t.TempDir()
	fPath := filepath.Join(tmp, "passwd")
	if err := os.WriteFile(fPath, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f, _, err := OpenRegularNoFollowOwnedByCurrentUID(tmp, fPath); err == nil {
		_ = f.Close()
		t.Fatalf("expected OpenRegularNoFollowOwnedByCurrentUID to fail closed on non-unix")
	}

	root, _, err := OpenPinnedRoot(tmp)
	if err != nil {
		t.Fatalf("OpenPinnedRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	if err := os.MkdirAll(filepath.Join(tmp, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "staged"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "staged", "sub/final"); err == nil {
		t.Fatalf("expected cross-directory RenameNoOverwriteInRoot to fail closed on non-unix")
	}
}
