//go:build windows

package security

import (
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSafeRootWindowsBasicAndHardlinkGuards(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitCfg := filepath.Join(dir, ".git", "config")
	if err := os.WriteFile(gitCfg, []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	subFile := filepath.Join(dir, "sub", "hello.txt")
	if err := os.MkdirAll(filepath.Dir(subFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(subFile, []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(gitCfg, filepath.Join(dir, "alias.txt")); err != nil {
		t.Fatalf("os.Link: %v", err)
	}

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	data, err := ReadFileInRoot(root, "sub/hello.txt", SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
		MaxBytes:        math.MaxInt64,
	})
	if err != nil || string(data) != "hello world" {
		t.Fatalf("ReadFileInRoot = (%q, %v), want (hello world, nil)", string(data), err)
	}

	if _, err := ReadFileInRoot(root, "sub/hello.txt", SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		MaxBytes:       4,
	}); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("MaxBytes exceeded err = %v, want ErrFileTooLarge", err)
	}

	if _, err := OpenReadOnlyInRoot(root, ".GIT/config", SafeOpenOptions{DenyGitMetadata: true, RegularOnly: true}); err == nil {
		t.Fatalf("expected .GIT/config to be rejected")
	}
	if _, err := OpenReadOnlyInRoot(root, "alias.txt", SafeOpenOptions{DenyGitMetadata: true, RegularOnly: true}); err == nil {
		t.Fatalf("expected hardlink to .git/config to be rejected")
	}
}

func TestSafeRootWindowsRejectsJunctionAndSymlink(t *testing.T) {
	dir := t.TempDir()
	gitDir := filepath.Join(dir, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(dir, "sub")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, gitDir).CombinedOutput(); err != nil {
		t.Skipf("mklink /J unavailable in test environment: %v (%s)", err, string(out))
	}

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	if _, err := OpenReadOnlyInRoot(root, "sub/config", SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	}); err == nil {
		t.Fatalf("expected junction traversal sub/config -> .git/config to be rejected")
	}
}
