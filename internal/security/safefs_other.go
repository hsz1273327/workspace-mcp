//go:build !unix && !windows

package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
)

// SafeRoot wraps an os.Root handle on non-Unix platforms.
type SafeRoot struct {
	mu       sync.RWMutex
	root     *os.Root
	rootPath string
	closed   bool
}

// OpenSafeRoot opens dir as a rooted handle on non-Unix platforms.
func OpenSafeRoot(dir string) (*SafeRoot, error) {
	if dir == "" {
		return nil, fmt.Errorf("safefs: root directory must not be empty")
	}
	cleanDir := filepath.Clean(dir)
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("safefs: open root %q: %w", cleanDir, err)
	}
	return &SafeRoot{root: root, rootPath: cleanDir}, nil
}

// OpenSafeOSRoot opens an *os.Root confined to dir.
func OpenSafeOSRoot(dir string) (*os.Root, error) {
	safeRoot, err := OpenSafeRoot(dir)
	if err != nil {
		return nil, err
	}
	safeRoot.mu.Lock()
	root := safeRoot.root
	safeRoot.root = nil
	safeRoot.mu.Unlock()
	_ = safeRoot.Close()
	if root == nil {
		return nil, fmt.Errorf("safefs: root %q unavailable", dir)
	}
	return root, nil
}

// Close releases the underlying root handle. Safe to call multiple times.
func (r *SafeRoot) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.root == nil {
		return nil
	}
	r.closed = true
	err := r.root.Close()
	r.root = nil
	return err
}

// OpenReadOnlyInRoot fails closed on non-Unix platforms when symlink-free or .git-denying
// semantics are requested, because component-pinned O_NOFOLLOW openat is unavailable.
func OpenReadOnlyInRoot(root *SafeRoot, rel string, opts SafeOpenOptions) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil root")
	}
	if _, err := parseSafeRelSegments(rel, opts.DenyGitMetadata); err != nil {
		return nil, err
	}
	if opts.RejectSymlinks || opts.DenyGitMetadata || opts.DenyHardlinks {
		return nil, fmt.Errorf("safefs: symlink-free and hardlink-checked open is unsupported on %s: %w", runtime.GOOS, errors.ErrUnsupported)
	}
	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.closed || root.root == nil {
		return nil, os.ErrClosed
	}
	f, err := root.root.Open(rel)
	if err != nil {
		return nil, err
	}
	if opts.RegularOnly {
		info, statErr := f.Stat()
		if statErr != nil || !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, pathInvalidErrorf("safefs: %q is not a regular file", rel)
		}
	}
	return f, nil
}

func openDirReadOnlyInRoot(root *SafeRoot, relDir string, denyGitMetadata bool) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil root")
	}
	if relDir != "" && relDir != "." {
		if _, err := parseSafeRelSegments(relDir, denyGitMetadata); err != nil {
			return nil, err
		}
	}
	return nil, fmt.Errorf("safefs: symlink-free directory listing is unsupported on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}

func fileNlink(os.FileInfo) uint64 {
	return 0
}

func fileOwnedByCurrentUser(os.FileInfo) bool {
	return true
}
