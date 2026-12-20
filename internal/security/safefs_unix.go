//go:build unix

package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// SafeRoot holds a pinned directory file descriptor opened with O_RDONLY|O_DIRECTORY|O_CLOEXEC
// and protects concurrent opens against Close() so callers never re-open the root by path string.
type SafeRoot struct {
	mu       sync.RWMutex
	dirfd    int
	rootPath string
	closed   bool
}

// OpenSafeRoot pins dir via an OS directory file descriptor.
func OpenSafeRoot(dir string) (*SafeRoot, error) {
	if dir == "" {
		return nil, fmt.Errorf("safefs: root directory must not be empty")
	}
	cleanDir := filepath.Clean(dir)
	//Why: Include O_NOFOLLOW so OpenSafeRoot fails closed if the root directory itself
	// was swapped to a symlink between path validation and opening.
	fd, err := unix.Open(cleanDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("safefs: open root %q: %w", cleanDir, err)
	}
	return &SafeRoot{
		dirfd:    fd,
		rootPath: cleanDir,
	}, nil
}

// Close releases the pinned directory file descriptor. Safe to call multiple times.
func (r *SafeRoot) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.dirfd < 0 {
		return nil
	}
	fd := r.dirfd
	r.dirfd = -1
	r.closed = true
	return unix.Close(fd)
}

// OpenReadOnlyInRoot opens rel relative to root's pinned dirfd using O_RDONLY|O_NONBLOCK|O_CLOEXEC
// and enforces the symlink, hardlink, regular-file, and .git metadata invariants in opts.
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

	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.closed || root.dirfd < 0 {
		return nil, os.ErrClosed
	}

	//Why: Always open with O_NONBLOCK on Unix (even when RegularOnly is false) so a
	// malicious FIFO planted in the repository cannot block the control plane indefinitely.
	fd, err := openInDirFD(root.dirfd, rel, segments, rejectSymlinks)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(root.rootPath, rel))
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
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink != 1 {
			_ = f.Close()
			return nil, fmt.Errorf("safefs: %q rejected due to hardlink link count", rel)
		}
	}
	if opts.DenyGitMetadata && isSameAsGitConfigFD(root.dirfd, info) {
		_ = f.Close()
		return nil, fmt.Errorf("safefs: %q resolves to .git/config metadata", rel)
	}
	return f, nil
}

// openNoSymlinksStepwise walks intermediate directories via openat(O_DIRECTORY|O_NOFOLLOW)
// and opens the leaf via openat(O_NOFOLLOW|O_NONBLOCK), closing intermediate fds on every path.
func openNoSymlinksStepwise(dirfd int, segments []string) (int, error) {
	curFD := dirfd
	owned := false
	for _, seg := range segments[:len(segments)-1] {
		nextFD, err := openatRetryEINTR(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
		if owned {
			_ = unix.Close(curFD)
		}
		if err != nil {
			return -1, err
		}
		curFD = nextFD
		owned = true
	}
	leaf := segments[len(segments)-1]
	fd, err := openatRetryEINTR(curFD, leaf, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
	if owned {
		_ = unix.Close(curFD)
	}
	return fd, err
}

func openatRetryEINTR(dirfd int, name string, flags int) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, flags, 0)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func isSameAsGitConfigFD(dirfd int, targetInfo os.FileInfo) bool {
	gitFD, err := openatRetryEINTR(dirfd, ".git", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(gitFD) }()
	//Why: Check both .git/config and .git/config.worktree for parity with safefs_windows.go
	// so inode aliases (e.g. bind mounts) to either config file are blocked under DenyGitMetadata.
	for _, name := range []string{"config", "config.worktree"} {
		cfgFD, openErr := openatRetryEINTR(gitFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
		if openErr != nil {
			continue
		}
		cfgFile := os.NewFile(uintptr(cfgFD), ".git/"+name)
		cfgInfo, statErr := cfgFile.Stat()
		_ = cfgFile.Close()
		if statErr == nil && os.SameFile(targetInfo, cfgInfo) {
			return true
		}
	}
	return false
}
