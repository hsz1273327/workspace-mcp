package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRenameNoOverwriteInRootAndRemoveEmptyDirsVerified(t *testing.T) {
	base := t.TempDir()
	root, _, err := OpenPinnedRoot(base)
	if err != nil {
		t.Fatalf("OpenPinnedRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	if err := os.MkdirAll(filepath.Join(base, "stage"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "dest", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "stage", "a.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "stage/a.txt", "dest/sub/a.txt"); err != nil {
		t.Fatalf("RenameNoOverwriteInRoot: %v", err)
	}

	// Second publish to same target must return ErrAlreadyExists.
	if err := os.WriteFile(filepath.Join(base, "stage", "b.txt"), []byte("dup"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "stage/b.txt", "dest/sub/a.txt"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// Intermediate symlink swap in destination must be rejected.
	if err := os.Symlink(filepath.Join(base, "dest"), filepath.Join(base, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "stage/b.txt", "linkdir/sub/b.txt"); err == nil {
		t.Fatalf("expected intermediate symlink in dstName to be rejected")
	}

	// RemoveEmptyDirsVerifiedInRoot cleans nested dirs and rejects intermediate symlinks.
	sub, created, err := OpenPinnedSubdirTrackedInfo(root, "clean/deep")
	if err != nil {
		t.Fatalf("OpenPinnedSubdirTrackedInfo: %v", err)
	}
	_ = sub.Close()
	if err := RemoveEmptyDirsVerifiedInRoot(root, created); err != nil {
		t.Fatalf("RemoveEmptyDirsVerifiedInRoot: %v", err)
	}
	if _, err := os.Stat(filepath.Join(base, "clean")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected clean/ to be removed, stat err=%v", err)
	}
}

func TestWindowsForbiddenCharsAndDevices(t *testing.T) {
	for _, seg := range []string{"a<b", "a>b", `a"b`, "a|b", "a?b", "a*b", "CONIN$", "CONOUT$"} {
		if _, err := ParseSafeRelSegmentsForOS(seg, true, "windows"); !errors.Is(err, ErrPathInvalidInput) {
			t.Errorf("ParseSafeRelSegmentsForOS(%q, windows) err=%v, want ErrPathInvalidInput", seg, err)
		}
	}
}
