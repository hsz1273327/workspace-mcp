package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR14_ReadRegularFileFromRootRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "real.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write real.txt: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatalf("symlink link.txt: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "realdir"), 0o755); err != nil {
		t.Fatalf("mkdir realdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "realdir", "nested.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatalf("write nested.txt: %v", err)
	}
	if err := os.Symlink(filepath.Join(dir, "realdir"), filepath.Join(dir, "linkdir")); err != nil {
		t.Fatalf("symlink linkdir: %v", err)
	}

	safeRoot, err := security.OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = safeRoot.Close() }()

	if _, _, err := readRegularFileFromRoot(safeRoot, "link.txt"); err == nil {
		t.Fatal("expected readRegularFileFromRoot to reject symlink file")
	}
	if _, _, err := readRegularFileFromRoot(safeRoot, "linkdir/nested.txt"); err == nil {
		t.Fatal("expected readRegularFileFromRoot to reject symlink parent directory")
	}
	got, _, err := readRegularFileFromRoot(safeRoot, "realdir/nested.txt")
	if err != nil || string(got) != "hi\n" {
		t.Fatalf("expected regular file read to succeed, got %q, err=%v", string(got), err)
	}
}

func TestR14_OpenNoSymlinkParentRootTrackedAndWriteAtomic(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	dir := t.TempDir()
	extDir := t.TempDir()
	if err := os.Symlink(extDir, filepath.Join(dir, "escape")); err != nil {
		t.Fatalf("symlink escape: %v", err)
	}
	root, err := security.OpenSafeOSRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeOSRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	if pr, _, owned, err := openNoSymlinkParentRootTracked(root, "escape/sub", true); err == nil {
		if owned && pr != nil {
			_ = pr.Close()
		}
		t.Fatal("expected openNoSymlinkParentRootTracked to reject symlinked parent")
	}
	if pr, _, owned, err := openNoSymlinkParentRootTracked(root, ".git/hooks", true); err == nil {
		if owned && pr != nil {
			_ = pr.Close()
		}
		t.Fatal("expected openNoSymlinkParentRootTracked to reject .git metadata segment")
	}

	extTarget := filepath.Join(extDir, "secret.txt")
	if err := os.WriteFile(extTarget, []byte("untouched\n"), 0o644); err != nil {
		t.Fatalf("write extTarget: %v", err)
	}
	if err := os.Symlink(extTarget, filepath.Join(dir, "newfile.txt")); err != nil {
		t.Fatalf("symlink newfile.txt: %v", err)
	}
	if err := writeAtomicInParentRoot(root, "newfile.txt", []byte("evil\n"), 0o644, true); err == nil {
		t.Fatal("expected createOnly writeAtomicInParentRoot to reject existing symlink via Link")
	}
	raw, err := os.ReadFile(extTarget)
	if err != nil || string(raw) != "untouched\n" {
		t.Fatalf("external symlink target was modified: %q, err=%v", string(raw), err)
	}
}

func TestR14_ApplyPatchConcurrentSymlinkSwapNeverWritesOutsideRepo(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privileges on Windows")
	}
	wsRoot := t.TempDir()
	extDir := t.TempDir()
	extFile := filepath.Join(extDir, "target.txt")
	if err := os.WriteFile(extFile, []byte("original\n"), 0o644); err != nil {
		t.Fatalf("write extFile: %v", err)
	}

	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	subDir := filepath.Join(repoDir, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	targetPath := filepath.Join(subDir, "target.txt")
	if err := os.WriteFile(targetPath, []byte("line1\n"), 0o644); err != nil {
		t.Fatalf("write target.txt: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	patchText := "diff --git a/sub/target.txt b/sub/target.txt\n--- a/sub/target.txt\n+++ b/sub/target.txt\n@@ -1,1 +1,1 @@\n-line1\n+line2\n"

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = os.Remove(targetPath)
				_ = os.Symlink(extFile, targetPath)
				_ = os.Remove(targetPath)
				_ = os.WriteFile(targetPath, []byte("line1\n"), 0o644)
			}
		}
	}()

	for i := 0; i < 40; i++ {
		if _, err := svc.ApplyPatch("github.com/acme/demo", patchText, false); errors.Is(err, ErrPatchParse) {
			close(stop)
			wg.Wait()
			t.Fatalf("patch failed to parse (race test would be vacuous): %v", err)
		}
		raw, err := os.ReadFile(extFile)
		if err != nil {
			close(stop)
			wg.Wait()
			t.Fatalf("read extFile: %v", err)
		}
		if string(raw) != "original\n" {
			close(stop)
			wg.Wait()
			t.Fatalf("concurrent symlink swap wrote to external file: got %q", string(raw))
		}
	}
	close(stop)
	wg.Wait()
}
