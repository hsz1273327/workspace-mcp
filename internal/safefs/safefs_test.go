package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCanonicalDirRoot(t *testing.T) {
	tmp := t.TempDir()
	got, err := CanonicalDirRoot(tmp)
	if err != nil {
		t.Fatalf("CanonicalDirRoot(%q) error = %v", tmp, err)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("expected absolute path, got %q", got)
	}

	if _, err := CanonicalDirRoot(""); err == nil {
		t.Fatalf("expected error for empty path")
	}
	if _, err := CanonicalDirRoot("relative/path"); err == nil {
		t.Fatalf("expected error for relative path")
	}
	if _, err := CanonicalDirRoot(tmp + "/../" + filepath.Base(tmp)); err == nil {
		t.Fatalf("expected error for unclean path")
	}
	f := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CanonicalDirRoot(f); err == nil {
		t.Fatalf("expected error for non-directory file")
	}
}

func TestRenameNoOverwrite(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "staged.tmp")
	dst := filepath.Join(tmp, "final.png")
	if err := os.WriteFile(src, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwrite(src, dst); err != nil {
		t.Fatalf("RenameNoOverwrite error = %v", err)
	}
	if _, err := os.Stat(src); !os.IsNotExist(err) {
		t.Fatalf("expected src removed after rename")
	}

	src2 := filepath.Join(tmp, "staged2.tmp")
	if err := os.WriteFile(src2, []byte("other"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RenameNoOverwrite(src2, dst); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}
}

func TestEnsureDirNoSymlink(t *testing.T) {
	tmp := t.TempDir()
	sub, err := EnsureDirNoSymlink(tmp, "renders/shot01")
	if err != nil {
		t.Fatalf("EnsureDirNoSymlink error = %v", err)
	}
	if info, err := os.Stat(sub); err != nil || !info.IsDir() {
		t.Fatalf("expected created dir, got err=%v", err)
	}

	outside := t.TempDir()
	link := filepath.Join(tmp, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	if _, err := EnsureDirNoSymlink(tmp, "escape/sub"); err == nil {
		t.Fatalf("expected symlink rejection")
	}
}

func TestOpenRegularNoFollowRejectsSymlinkedParent(t *testing.T) {
	tmp := t.TempDir()
	outside := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(outside, "secret.png")
	if err := os.WriteFile(secret, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	outbox := filepath.Join(tmp, "outbox")
	if err := os.MkdirAll(outbox, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(outbox, "linkdir")
	if err := os.Symlink(outside, linkDir); err != nil {
		t.Fatal(err)
	}
	if f, _, err := OpenRegularNoFollowUnderBase(outbox, filepath.Join(linkDir, "secret.png")); err == nil {
		_ = f.Close()
		t.Fatalf("expected OpenRegularNoFollowUnderBase to reject file under symlinked subdirectory")
	}
	// Standalone OpenRegularNoFollow must allow legitimate symlinked ancestor dirs
	// (e.g. macOS /var -> /private/var) while still rejecting leaf symlinks.
	f, _, err := OpenRegularNoFollow(filepath.Join(linkDir, "secret.png"))
	if err != nil {
		t.Fatalf("expected standalone OpenRegularNoFollow with symlinked ancestor to succeed, got %v", err)
	}
	_ = f.Close()

	leafLink := filepath.Join(outbox, "leaf-link.png")
	if err := os.Symlink(secret, leafLink); err != nil {
		t.Fatal(err)
	}
	if lf, _, err := OpenRegularNoFollow(leafLink); err == nil {
		_ = lf.Close()
		t.Fatalf("expected OpenRegularNoFollow to reject leaf symlink")
	}
}

func TestOpenPinnedDirRejectsSymlinkCanonicalRoot(t *testing.T) {
	tmp := t.TempDir()
	realDir := filepath.Join(tmp, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkRoot := filepath.Join(tmp, "linkroot")
	if err := os.Symlink(realDir, linkRoot); err != nil {
		t.Fatal(err)
	}
	if root, _, _, err := OpenPinnedDirTracked(linkRoot, "sub"); err == nil {
		_ = root.Close()
		t.Fatalf("expected OpenPinnedDirTracked to reject symlinked canonicalRoot")
	}
}

func TestParseSafeRelSegmentsForOSWindowsReservedDeviceNames(t *testing.T) {
	rejected := []string{
		"CON",
		"prn",
		"Aux.txt",
		"nul.png",
		"com1",
		"COM9.tar.gz",
		"lpt1.log",
		"LPT9",
		"nested/CON.txt",
		"CON .txt",
	}
	for _, rel := range rejected {
		if _, err := ParseSafeRelSegmentsForOS(rel, true, "windows"); err == nil {
			t.Errorf("ParseSafeRelSegmentsForOS(%q, windows) succeeded, want error", rel)
		}
	}
	for _, okRel := range []string{"CONSOLE.txt", "COM10.bin", "LPT0.txt", "nested/normal.png"} {
		if _, err := ParseSafeRelSegmentsForOS(okRel, true, "windows"); err != nil {
			t.Errorf("ParseSafeRelSegmentsForOS(%q, windows) unexpected error: %v", okRel, err)
		}
	}
	// POSIX platforms do not reserve DOS device basenames.
	if _, err := ParseSafeRelSegmentsForOS("CON.txt", true, "linux"); err != nil {
		t.Errorf("ParseSafeRelSegmentsForOS(CON.txt, linux) unexpected error: %v", err)
	}
}

func TestOpenPinnedSubdirTrackedInfoRecordsCreatedDirOnPostMkdirFailure(t *testing.T) {
	baseDir := t.TempDir()
	baseRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseRoot.Close() }()

	prevHook := openPinnedSubdirAfterLstatHook
	t.Cleanup(func() { openPinnedSubdirAfterLstatHook = prevHook })
	openPinnedSubdirAfterLstatHook = func(cur *os.Root, seg string) {
		if seg == "fresh" {
			// Rename fresh away (keeping its inode allocated) and recreate fresh so SameFile fails deterministically.
			_ = os.Rename(filepath.Join(baseDir, seg), filepath.Join(baseDir, seg+"_moved"))
			_ = cur.Mkdir(seg, 0o755)
		}
	}

	sub, created, err := OpenPinnedSubdirTrackedInfo(baseRoot, "fresh")
	if err == nil {
		_ = sub.Close()
		t.Fatalf("expected concurrent directory replacement error")
	}
	if len(created) != 1 || created[0].Rel != "fresh" || created[0].Info == nil {
		t.Fatalf("expected created slice to record newly created dir 'fresh' with FileInfo, got %+v", created)
	}
}

func TestRemoveEmptyDirsVerifiedInRoot(t *testing.T) {
	baseDir := t.TempDir()
	baseRoot, err := os.OpenRoot(baseDir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = baseRoot.Close() }()

	sub, created, err := OpenPinnedSubdirTrackedInfo(baseRoot, "a/b/c")
	if err != nil {
		t.Fatalf("OpenPinnedSubdirTrackedInfo: %v", err)
	}
	_ = sub.Close()
	if len(created) != 3 {
		t.Fatalf("expected 3 created dirs, got %d", len(created))
	}
	if err := RemoveEmptyDirsVerifiedInRoot(baseRoot, created); err != nil {
		t.Fatalf("RemoveEmptyDirsVerifiedInRoot: %v", err)
	}
	if _, err := os.Stat(filepath.Join(baseDir, "a")); !os.IsNotExist(err) {
		t.Fatalf("expected created directory tree 'a' to be removed, stat err=%v", err)
	}
}
