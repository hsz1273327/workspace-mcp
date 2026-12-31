package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRenameNoOverwriteInRootSameDirCrossDirAndRollbackHooks(t *testing.T) {
	tmp := t.TempDir()
	root, _, err := OpenPinnedRoot(tmp)
	if err != nil {
		t.Fatalf("OpenPinnedRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// 1. Same-directory happy path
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

	// 2. Cross-directory happy path + ErrAlreadyExists
	if err := os.MkdirAll(filepath.Join(tmp, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "staged2"), []byte("two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "staged2", "sub/final2"); err != nil {
		t.Fatalf("cross-dir publish failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "staged3"), []byte("three"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "staged3", "sub/final2"); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}

	// 3. Same-directory concurrent leaf swap between Lstat and Link must reject & rollback.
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
		t.Fatalf("expected ErrDestinationCollision on leaf swap, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(tmp, "swap_dst")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected swap_dst rolled back, got %v", statErr)
	}

	// 4. Post-link verification failure must roll back destination leaf.
	if err := os.WriteFile(filepath.Join(tmp, "verify_src"), []byte("v"), 0o600); err != nil {
		t.Fatal(err)
	}
	origAfter := afterRenameLinkVerifyHook
	afterRenameLinkVerifyHook = func(_ *os.Root, _ string) error {
		return errors.New("injected verify failure")
	}
	err = RenameNoOverwriteInRoot(root, "verify_src", "sub/verify_dst")
	afterRenameLinkVerifyHook = origAfter
	if !errors.Is(err, ErrDestinationCollision) {
		t.Fatalf("expected ErrDestinationCollision on post-link verify failure, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(tmp, "sub", "verify_dst")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected sub/verify_dst rolled back, got %v", statErr)
	}
}

func TestRemoveEmptyDirsVerifiedInRootRejectsIntermediateSymlink(t *testing.T) {
	tmp := t.TempDir()
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(outside, "victim"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(tmp, "linkdir")); err != nil {
		t.Fatal(err)
	}
	root, _, err := OpenPinnedRoot(tmp)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	fi, err := os.Lstat(filepath.Join(outside, "victim"))
	if err != nil {
		t.Fatal(err)
	}
	_ = RemoveEmptyDirsVerifiedInRoot(root, []CreatedDir{{Rel: "linkdir/victim", Info: fi}})
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatalf("outside victim dir should NOT have been removed through symlink: %v", err)
	}
}

func TestParseSafeRelSegmentsForOSWindowsReservedAndForbiddenChars(t *testing.T) {
	for _, bad := range []string{"a<b.txt", "a:b.txt", "CONIN$", "CONOUT$.txt", "dir/a|b"} {
		if _, err := ParseSafeRelSegmentsForOS(bad, false, "windows"); err == nil {
			t.Errorf("ParseSafeRelSegmentsForOS(%q, windows) = nil, want error", bad)
		}
	}
}
