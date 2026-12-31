//go:build unix

package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRenameNoOverwriteInRootCrossDirAndSymlinkUnix(t *testing.T) {
	tmp := t.TempDir()
	root, _, err := OpenPinnedRoot(tmp)
	if err != nil {
		t.Fatalf("OpenPinnedRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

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
	if err := os.Symlink(filepath.Join(tmp, "sub"), filepath.Join(tmp, "sublink")); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwriteInRoot(root, "staged3", "sublink/escape"); err == nil {
		t.Fatalf("expected intermediate destination symlink to be rejected")
	}

	// Cross-directory concurrent leaf swap between Lstat and Link must reject & rollback.
	if err := os.WriteFile(filepath.Join(tmp, "other_inode"), []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "xswap_src"), []byte("orig"), 0o600); err != nil {
		t.Fatal(err)
	}
	origBefore := beforeRenameLinkHook
	beforeRenameLinkHook = func(srcParent, _ *os.Root, srcLeaf, _ string) {
		_ = srcParent.Remove(srcLeaf)
		_ = srcParent.Link("other_inode", srcLeaf)
	}
	err = RenameNoOverwriteInRoot(root, "xswap_src", "sub/xswap_dst")
	beforeRenameLinkHook = origBefore
	if !errors.Is(err, ErrDestinationCollision) {
		t.Fatalf("expected ErrDestinationCollision on cross-dir leaf swap, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(tmp, "sub", "xswap_dst")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected sub/xswap_dst rolled back, got %v", statErr)
	}

	// Cross-directory post-link verification failure must roll back destination leaf.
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
		t.Fatalf("expected ErrDestinationCollision on cross-dir post-link verify failure, got %v", err)
	}
	if _, statErr := os.Lstat(filepath.Join(tmp, "sub", "verify_dst")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected sub/verify_dst rolled back, got %v", statErr)
	}
}

func TestOpenRegularNoFollowOwnedByCurrentUIDRejectsSymlinkAndUnsafeModes(t *testing.T) {
	anchor := t.TempDir()
	goodDir := filepath.Join(anchor, "nss-good")
	if err := os.Mkdir(goodDir, 0o700); err != nil {
		t.Fatal(err)
	}
	goodFile := filepath.Join(goodDir, "passwd")
	if err := os.WriteFile(goodFile, []byte("u:x:1000:1000::/tmp:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, _, err := OpenRegularNoFollowOwnedByCurrentUID(anchor, goodFile)
	if err != nil {
		t.Fatalf("expected valid 0700 UID-owned file to open, got %v", err)
	}
	_ = f.Close()

	// Symlinked parent directory under anchor must be rejected.
	linkDir := filepath.Join(anchor, "nss-link")
	if err := os.Symlink(goodDir, linkDir); err != nil {
		t.Fatal(err)
	}
	if f2, _, err := OpenRegularNoFollowOwnedByCurrentUID(anchor, filepath.Join(linkDir, "passwd")); err == nil {
		_ = f2.Close()
		t.Fatalf("expected symlinked parent directory under anchor to be rejected")
	}

	// Group-writable parent directory must be rejected.
	wideDir := filepath.Join(anchor, "nss-wide")
	if err := os.Mkdir(wideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideDir, 0o770); err != nil {
		t.Fatal(err)
	}
	wideFile := filepath.Join(wideDir, "passwd")
	if err := os.WriteFile(wideFile, []byte("u:x:1000:1000::/tmp:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f3, _, err := OpenRegularNoFollowOwnedByCurrentUID(anchor, wideFile); err == nil {
		_ = f3.Close()
		t.Fatalf("expected group-writable parent directory to be rejected")
	}

	// 0644 file inside a safe 0755 parent directory (default umask 022) must be accepted,
	// while group/world-writable files (0664/0660/0666) must be rejected.
	safeDir := filepath.Join(anchor, "nss-safe-dir")
	if err := os.Mkdir(safeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	readableFile := filepath.Join(safeDir, "readable-0644")
	if err := os.WriteFile(readableFile, []byte("u:x:1000:1000::/tmp:/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(readableFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if f4, _, err := OpenRegularNoFollowOwnedByCurrentUID(anchor, readableFile); err != nil {
		t.Fatalf("expected 0644 file inside 0755 dir to be accepted, got %v", err)
	} else {
		_ = f4.Close()
	}
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{name: "umask002-group-writable", mode: 0o664},
		{name: "group-writable", mode: 0o660},
		{name: "world-writable", mode: 0o666},
	} {
		p := filepath.Join(safeDir, tc.name)
		if err := os.WriteFile(p, []byte("u:x:1000:1000::/tmp:/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, tc.mode); err != nil {
			t.Fatal(err)
		}
		if fx, _, err := OpenRegularNoFollowOwnedByCurrentUID(anchor, p); err == nil {
			_ = fx.Close()
			t.Fatalf("expected %s file (%#o) to be rejected", tc.name, tc.mode)
		}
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
	err = RemoveEmptyDirsVerifiedInRoot(root, []CreatedDir{{Rel: "linkdir/victim", Info: fi}})
	if err == nil {
		t.Fatalf("expected RemoveEmptyDirsVerifiedInRoot to reject intermediate symlink")
	}
	if !errors.Is(err, ErrDestinationCollision) {
		t.Fatalf("expected ErrDestinationCollision, got %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "victim")); err != nil {
		t.Fatalf("outside victim dir should NOT have been removed through symlink: %v", err)
	}
}
