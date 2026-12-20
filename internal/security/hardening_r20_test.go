//go:build unix

package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSafeRelSegmentsRejectsWindowsADSR20(t *testing.T) {
	blocked := []string{
		".git:stream",
		"config:secret",
		"sub/file.txt:stream",
		`sub\file.txt:stream`,
		"sub/.git:ads/file",
	}
	for _, rel := range blocked {
		if _, err := parseSafeRelSegmentsForOS(rel, true, "windows"); err == nil {
			t.Errorf("expected Windows ADS path %q to be rejected", rel)
		}
	}
	// Normal Windows relative path should still succeed.
	if segs, err := parseSafeRelSegmentsForOS(`sub\file.txt`, true, "windows"); err != nil || len(segs) != 2 {
		t.Fatalf("expected normal Windows path to pass, got segs=%v err=%v", segs, err)
	}
}

func TestOpenSafeRootRejectsSymlinkRootR20(t *testing.T) {
	parent := t.TempDir()
	realDir := filepath.Join(parent, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkDir := filepath.Join(parent, "link")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}
	root, err := OpenSafeRoot(linkDir)
	if err == nil {
		_ = root.Close()
		t.Fatal("expected OpenSafeRoot to reject symlink root directory")
	}
}
