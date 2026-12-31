package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRenameNoOverwriteInRootSameDirAndRollbackHooks(t *testing.T) {
	tmp := t.TempDir()
	root, _, err := OpenPinnedRoot(tmp)
	if err != nil {
		t.Fatalf("OpenPinnedRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// 1. Same-directory happy path + ErrAlreadyExists
	if err := os.WriteFile(filepath.Join(tmp, "staged1"), []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "staged1", "final1"); err != nil {
		t.Fatalf("same-dir publish failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "staged1")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected staged1 removed, got %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(tmp, "final1")); err != nil || string(got) != "one" {
		t.Fatalf("final1 = %q, %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "staged3"), []byte("three"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "staged3", "final1"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists on same-dir collision, got %v", err)
	}

	// 2. Same-directory concurrent leaf swap between Lstat and Link must reject & rollback.
	if err := os.WriteFile(filepath.Join(tmp, "swap_src"), []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "other_inode"), []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	origBefore := beforeRenameLinkHook
	beforeRenameLinkHook = func(srcParent, _ *os.Root, srcLeaf, _ string) {
		_ = srcParent.Remove(srcLeaf)
		_ = srcParent.Link("other_inode", srcLeaf)
	}
	err = RenameNoOverwriteInRoot(root, "swap_src", "swap_dst")
	beforeRenameLinkHook = origBefore
	if !errors.Is(err, ErrDestinationCollision) {
		t.Fatalf("expected ErrDestinationCollision on same-dir leaf swap, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(tmp, "swap_dst")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected swap_dst rolled back, got %v", statErr)
	}

	// 3. Post-link verification failure must roll back destination leaf.
	if err := os.WriteFile(filepath.Join(tmp, "verify_src"), []byte("v"), 0o600); err != nil {
		t.Fatal(err)
	}
	origAfter := afterRenameLinkVerifyHook
	afterRenameLinkVerifyHook = func(_ *os.Root, _ string) error {
		return errors.New("injected verify failure")
	}
	err = RenameNoOverwriteInRoot(root, "verify_src", "verify_dst")
	afterRenameLinkVerifyHook = origAfter
	if !errors.Is(err, ErrDestinationCollision) {
		t.Fatalf("expected ErrDestinationCollision on post-link verify failure, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(tmp, "verify_dst")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected verify_dst rolled back, got %v", statErr)
	}
}

func TestParseSafeRelSegmentsForOSWindowsReservedAndForbiddenChars(t *testing.T) {
	for _, bad := range []string{"a<b.txt", "a:b.txt", "CONIN$", "CONOUT$.txt", "dir/a|b"} {
		if _, err := ParseSafeRelSegmentsForOS(bad, false, "windows"); err == nil {
			t.Errorf("ParseSafeRelSegmentsForOS(%q, false, windows) = nil, want error", bad)
		}
	}
}
