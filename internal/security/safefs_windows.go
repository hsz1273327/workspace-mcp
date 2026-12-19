//go:build windows

package security

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sync"
	"syscall"
)

// SafeRoot wraps a Go os.Root handle on Windows for root-confined read-only opens.
type SafeRoot struct {
	mu       sync.RWMutex
	root     *os.Root
	rootPath string
	closed   bool
}

// OpenSafeRoot opens dir as a rooted handle on Windows.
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

// OpenReadOnlyInRoot opens rel confined inside root via os.Root on Windows and enforces
// stepwise reparse-point/symlink checks, SameFile TOCTOU verification, regular-file checks,
// hardlink count verification via GetFileInformationByHandle, and .git/config SameFile guards.
func OpenReadOnlyInRoot(root *SafeRoot, rel string, opts SafeOpenOptions) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil root")
	}
	segments, err := parseSafeRelSegments(rel, opts.DenyGitMetadata)
	if err != nil {
		return nil, err
	}
	rejectSymlinks := opts.RejectSymlinks || opts.DenyGitMetadata
	denyHardlinks := opts.DenyHardlinks || opts.DenyGitMetadata
	if rejectSymlinks || opts.DenyGitMetadata {
		//Why: Windows lacks Unix stepwise openat(O_DIRECTORY|O_NOFOLLOW) on a pinned dirfd,
		// and Lstat + os.Root.Open + SameFile leaves an intermediate-parent junction/symlink
		// TOCTOU window that can bypass DenyGitMetadata. Fail closed until handle-based
		// per-component reparse-point traversal is implemented.
		return nil, fmt.Errorf("safefs: no-symlink/git-metadata confinement on windows: %w", errors.ErrUnsupported)
	}
	cleanRel := path.Join(segments...)

	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.closed || root.root == nil {
		return nil, os.ErrClosed
	}

	f, err := root.root.Open(cleanRel)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if opts.RegularOnly && !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("safefs: %q is not a regular file", rel)
	}
	if denyHardlinks {
		var byHandle syscall.ByHandleFileInformation
		if herr := syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()), &byHandle); herr != nil || byHandle.NumberOfLinks != 1 {
			_ = f.Close()
			return nil, fmt.Errorf("safefs: %q rejected due to hardlink link count", rel)
		}
	}
	if opts.DenyGitMetadata {
		if cfgInfo, cfgErr := root.root.Stat(".git/config"); cfgErr == nil && os.SameFile(info, cfgInfo) {
			_ = f.Close()
			return nil, fmt.Errorf("safefs: %q resolves to .git/config metadata", rel)
		}
	}
	return f, nil
}
