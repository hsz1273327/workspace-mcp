//go:build unix

package security

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"time"
)

func TestHasGitMetadataSegment(t *testing.T) {
	blocked := []string{
		".git",
		".GIT",
		".git/config",
		"sub/.git/HEAD",
		`sub\.git\config`,
		".git./config",
		".git /config",
		"a/b/.GiT../x",
	}
	for _, p := range blocked {
		if !HasGitMetadataSegment(p) {
			t.Errorf("HasGitMetadataSegment(%q) = false, want true", p)
		}
	}
	allowed := []string{
		".github/workflows/ci.yml",
		".gitignore",
		"src/git/helper.go",
		"docs/architecture.md",
	}
	for _, p := range allowed {
		if HasGitMetadataSegment(p) {
			t.Errorf("HasGitMetadataSegment(%q) = true, want false", p)
		}
	}
}

func TestSafeRootSymlinksGitMetadataBackslashAndMaxBytes(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()

	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte("secret-git-config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "hello.txt"), []byte("hello world"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sub", "hello.txt"), filepath.Join(dir, "inroot_link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(dir, "escape_link.txt")); err != nil {
		t.Fatal(err)
	}

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// Valid read within MaxBytes boundary.
	data, err := ReadFileInRoot(root, "sub/hello.txt", SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
		MaxBytes:        int64(len("hello world")),
	})
	if err != nil || string(data) != "hello world" {
		t.Fatalf("valid ReadFileInRoot = (%q, %v), want (hello world, nil)", string(data), err)
	}

	// MaxBytes == math.MaxInt64 must not overflow LimitReader.
	dataMax, err := ReadFileInRoot(root, "sub/hello.txt", SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		MaxBytes:       math.MaxInt64,
	})
	if err != nil || string(dataMax) != "hello world" {
		t.Fatalf("ReadFileInRoot(MaxInt64) = (%q, %v), want (hello world, nil)", string(dataMax), err)
	}

	// MaxBytes exceeded -> ErrFileTooLarge.
	_, err = ReadFileInRoot(root, "sub/hello.txt", SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		MaxBytes:       5,
	})
	if !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("MaxBytes exceeded err = %v, want ErrFileTooLarge", err)
	}

	// Root-internal symlink and escaping symlink rejected with ErrPathPolicyBlocked.
	for _, link := range []string{"inroot_link.txt", "escape_link.txt"} {
		if _, err := OpenReadOnlyInRoot(root, link, SafeOpenOptions{RejectSymlinks: true, RegularOnly: true}); !errors.Is(err, ErrPathPolicyBlocked) {
			t.Fatalf("expected symlink %q to be rejected with ErrPathPolicyBlocked, got %v", link, err)
		}
	}
	// Escaping symlink must be rejected with ErrPathPolicyBlocked (EXDEV/RESOLVE_BENEATH) even when RejectSymlinks is false.
	if _, err := OpenReadOnlyInRoot(root, "escape_link.txt", SafeOpenOptions{RejectSymlinks: false, RegularOnly: true}); !errors.Is(err, ErrPathPolicyBlocked) {
		t.Fatalf("expected escaping symlink to be rejected with ErrPathPolicyBlocked even when RejectSymlinks=false, got %v", err)
	}

	// .git / .GIT / backslash paths rejected.
	for _, bad := range []string{".git/config", ".GIT/config", `a\.git\config`, `a\b`, "../outside/secret.txt", "/etc/passwd"} {
		if _, err := OpenReadOnlyInRoot(root, bad, SafeOpenOptions{DenyGitMetadata: true, RegularOnly: true}); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestSafeRootFIFONonBlockingAndRegularOnly(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	done := make(chan error, 1)
	go func() {
		_, openErr := OpenReadOnlyInRoot(root, "pipe.fifo", SafeOpenOptions{
			RejectSymlinks: true,
			RegularOnly:    true,
		})
		done <- openErr
	}()

	select {
	case openErr := <-done:
		if openErr == nil {
			t.Fatalf("expected FIFO to be rejected when RegularOnly=true")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("OpenReadOnlyInRoot blocked on FIFO instead of opening with O_NONBLOCK")
	}
}

func TestSafeRootHardlinkAndGitConfigSameFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitCfg := filepath.Join(dir, ".git", "config")
	if err := os.WriteFile(gitCfg, []byte("[core]\n\trepositoryformatversion = 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(gitCfg, filepath.Join(dir, "innocent.txt")); err != nil {
		t.Fatalf("os.Link: %v", err)
	}
	normal := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(normal, []byte("abc"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(normal, filepath.Join(dir, "b.txt")); err != nil {
		t.Fatalf("os.Link normal: %v", err)
	}

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	// Hardlink to .git/config rejected by DenyGitMetadata (even without explicit DenyHardlinks).
	if _, err := OpenReadOnlyInRoot(root, "innocent.txt", SafeOpenOptions{DenyGitMetadata: true, RegularOnly: true}); err == nil {
		t.Fatalf("expected hardlink to .git/config to be rejected")
	}
	// Ordinary hardlink rejected when DenyHardlinks=true.
	if _, err := OpenReadOnlyInRoot(root, "b.txt", SafeOpenOptions{DenyHardlinks: true, RegularOnly: true}); err == nil {
		t.Fatalf("expected hardlink b.txt to be rejected when DenyHardlinks=true")
	}
}

func TestOpenNoSymlinksStepwiseFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a", "b", "file.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a", "b"), filepath.Join(dir, "a", "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "a", "b", "file.txt"), filepath.Join(dir, "a", "b", "linkfile")); err != nil {
		t.Fatal(err)
	}

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	fd, err := openNoSymlinksStepwise(root.dirfd, []string{"a", "b", "file.txt"})
	if err != nil {
		t.Fatalf("openNoSymlinksStepwise valid path: %v", err)
	}
	_ = syscall.Close(fd)

	if fd, err := openNoSymlinksStepwise(root.dirfd, []string{"a", "linkdir", "file.txt"}); err == nil {
		_ = syscall.Close(fd)
		t.Fatalf("expected intermediate symlink to be rejected")
	}
	if fd, err := openNoSymlinksStepwise(root.dirfd, []string{"a", "b", "linkfile"}); err == nil {
		_ = syscall.Close(fd)
		t.Fatalf("expected leaf symlink to be rejected")
	}
}

func TestSafeRootConcurrentDirSwapToGitSymlinkTOCTOU(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	const secret = "TOP-SECRET-GIT-CONFIG"
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	realDir := filepath.Join(dir, "real_sub")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "config"), []byte("safe-content"), 0o644); err != nil {
		t.Fatal(err)
	}
	subPath := filepath.Join(dir, "sub")

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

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
				_ = os.RemoveAll(subPath)
				_ = os.Symlink(filepath.Join(dir, ".git"), subPath)
				_ = os.Remove(subPath)
				_ = os.Mkdir(subPath, 0o755)
				_ = os.WriteFile(filepath.Join(subPath, "config"), []byte("safe-content"), 0o644)
			}
		}
	}()

	for i := 0; i < 300; i++ {
		data, readErr := ReadFileInRoot(root, "sub/config", SafeOpenOptions{
			DenyGitMetadata: true,
			RegularOnly:     true,
		})
		if readErr == nil && string(data) == secret {
			close(stop)
			wg.Wait()
			t.Fatalf("TOCTOU breach: read .git/config secret via swapped symlink")
		}
	}
	close(stop)
	wg.Wait()
}

func TestSafeRootConcurrentCloseAndOpenRace(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				f, openErr := OpenReadOnlyInRoot(root, "f.txt", SafeOpenOptions{RejectSymlinks: true, RegularOnly: true})
				if openErr == nil {
					_ = f.Close()
				}
			}
		}()
	}
	time.Sleep(2 * time.Millisecond)
	_ = root.Close()
	_ = root.Close() // idempotent
	wg.Wait()

	if _, err := OpenReadOnlyInRoot(root, "f.txt", SafeOpenOptions{RejectSymlinks: true}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("expected os.ErrClosed after Close, got: %v", err)
	}
}

func TestPathGuardOpenFIFONonBlocking(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "guard.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	guard, err := NewPathGuard(dir, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, openErr := guard.Open(fifoPath)
		done <- openErr
	}()
	select {
	case openErr := <-done:
		if openErr == nil {
			t.Fatalf("expected PathGuard.Open on FIFO to fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("PathGuard.Open blocked on FIFO instead of failing non-blockingly")
	}
}
