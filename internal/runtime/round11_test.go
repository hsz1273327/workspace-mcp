package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRound11_EvalSymlinksBestEffortDanglingSymlink(t *testing.T) {
	ws := t.TempDir()
	outside := filepath.Join(t.TempDir(), "outside-target")
	link := filepath.Join(ws, "dangling")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	got := evalSymlinksBestEffort(link)
	want := evalSymlinksBestEffort(outside)
	if got != want {
		t.Fatalf("evalSymlinksBestEffort(%q) = %q, want %q", link, got, want)
	}

	// Symlink loop must terminate safely without hanging.
	a := filepath.Join(ws, "a")
	b := filepath.Join(ws, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Fatalf("symlink a: %v", err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatalf("symlink b: %v", err)
	}
	_ = evalSymlinksBestEffort(a)
}
