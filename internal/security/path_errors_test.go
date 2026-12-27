package security

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

func TestParseSafeRelSegmentsForOSSentinels(t *testing.T) {
	tests := []struct {
		name          string
		goos          string
		rel           string
		denyGit       bool
		wantSecErr    error
		wantSafeFSErr error
	}{
		{
			name:          "windows_trailing_dot",
			goos:          "windows",
			rel:           "dir/file.",
			denyGit:       true,
			wantSecErr:    ErrPathInvalidInput,
			wantSafeFSErr: safefs.ErrPathInvalidInput,
		},
		{
			name:          "windows_trailing_space",
			goos:          "windows",
			rel:           "dir/file ",
			denyGit:       true,
			wantSecErr:    ErrPathInvalidInput,
			wantSafeFSErr: safefs.ErrPathInvalidInput,
		},
		{
			name:          "windows_ads_colon",
			goos:          "windows",
			rel:           "dir/file.txt:stream",
			denyGit:       true,
			wantSecErr:    ErrPathInvalidInput,
			wantSafeFSErr: safefs.ErrPathInvalidInput,
		},
		{
			name:          "windows_reserved_device",
			goos:          "windows",
			rel:           "dir/CON.txt",
			denyGit:       true,
			wantSecErr:    ErrPathInvalidInput,
			wantSafeFSErr: safefs.ErrPathInvalidInput,
		},
		{
			name:          "windows_git_metadata",
			goos:          "windows",
			rel:           `.GIT\config`,
			denyGit:       true,
			wantSecErr:    ErrPathPolicyBlocked,
			wantSafeFSErr: safefs.ErrPathPolicyBlocked,
		},
		{
			name:          "linux_parent_traversal",
			goos:          "linux",
			rel:           "../escape.txt",
			denyGit:       true,
			wantSecErr:    ErrPathInvalidInput,
			wantSafeFSErr: safefs.ErrPathInvalidInput,
		},
		{
			name:          "linux_git_metadata",
			goos:          "linux",
			rel:           ".git/config",
			denyGit:       true,
			wantSecErr:    ErrPathPolicyBlocked,
			wantSafeFSErr: safefs.ErrPathPolicyBlocked,
		},
		{
			name:          "plan9_parent_traversal",
			goos:          "plan9",
			rel:           "a/../b.txt",
			denyGit:       true,
			wantSecErr:    ErrPathInvalidInput,
			wantSafeFSErr: safefs.ErrPathInvalidInput,
		},
		{
			name:          "plan9_git_metadata",
			goos:          "plan9",
			rel:           ".git/HEAD",
			denyGit:       true,
			wantSecErr:    ErrPathPolicyBlocked,
			wantSafeFSErr: safefs.ErrPathPolicyBlocked,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := safefs.ParseSafeRelSegmentsForOS(tc.rel, tc.denyGit, tc.goos); !errors.Is(err, tc.wantSafeFSErr) {
				t.Fatalf("safefs.ParseSafeRelSegmentsForOS(%q, %q) err = %v, want %v", tc.rel, tc.goos, err, tc.wantSafeFSErr)
			}
			_, err := parseSafeRelSegmentsForOS(tc.rel, tc.denyGit, tc.goos)
			if !errors.Is(err, tc.wantSecErr) {
				t.Fatalf("parseSafeRelSegmentsForOS(%q, %q) err = %v, want security sentinel %v", tc.rel, tc.goos, err, tc.wantSecErr)
			}
			if !errors.Is(err, tc.wantSafeFSErr) {
				t.Fatalf("parseSafeRelSegmentsForOS(%q, %q) err = %v, want wrapped safefs sentinel %v", tc.rel, tc.goos, err, tc.wantSafeFSErr)
			}
		})
	}
}

func TestOpenReadOnlyInRootRejectsSymlinkWithPolicySentinel(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix symlink test")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	root, err := OpenSafeRoot(dir)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	if _, err := OpenReadOnlyInRoot(root, "link.txt", SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
	}); !errors.Is(err, ErrPathPolicyBlocked) {
		t.Fatalf("expected symlink rejection to wrap ErrPathPolicyBlocked, got %v", err)
	}
}
