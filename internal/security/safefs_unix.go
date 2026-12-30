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

// afterSafeRootOpenHook is an optional test-only hook invoked between OpenSafeRoot
// and os.OpenRoot in OpenSafeOSRoot to deterministically exercise TOCTOU detection.
var afterSafeRootOpenHook func()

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

// OpenSafeOSRoot opens an *os.Root confined to dir after pinning dir with O_NOFOLLOW
// and verifying via fstat/Stat(".") that os.OpenRoot bound the exact same directory inode.
func OpenSafeOSRoot(dir string) (*os.Root, error) {
	safeRoot, err := OpenSafeRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = safeRoot.Close() }()

	var pinnedStat unix.Stat_t
	if err := unix.Fstat(safeRoot.dirfd, &pinnedStat); err != nil {
		return nil, fmt.Errorf("safefs: stat pinned root %q: %w", safeRoot.rootPath, err)
	}
	if afterSafeRootOpenHook != nil {
		afterSafeRootOpenHook()
	}
	//Why: Keep safeRoot's O_NOFOLLOW dirfd open across os.OpenRoot and compare Dev/Ino
	// against root.Stat(".") so a concurrent symlink swap between verification and reopen
	// is detected and rejected deterministically.
	root, err := os.OpenRoot(safeRoot.rootPath)
	if err != nil {
		return nil, fmt.Errorf("safefs: open os.Root %q: %w", safeRoot.rootPath, err)
	}
	rootInfo, err := root.Stat(".")
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("safefs: verify os.Root %q: %w", safeRoot.rootPath, err)
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok || uint64(rootStat.Dev) != uint64(pinnedStat.Dev) || uint64(rootStat.Ino) != uint64(pinnedStat.Ino) {
		_ = root.Close()
		return nil, fmt.Errorf("safefs: root %q changed during open", safeRoot.rootPath)
	}
	return root, nil
}

// SafeRootFromOSRoot derives a SafeRoot pinned to the exact same directory inode as
// an already-opened *os.Root without reopening by path string.
//
// Why: Reopening a path string for a second handle (e.g. ApplyPatch needing both *os.Root
// and *SafeRoot) introduces an ancestor/leaf symlink-swap TOCTOU window between opens.
func SafeRootFromOSRoot(root *os.Root, label string) (*SafeRoot, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil os.Root")
	}
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("safefs: open pinned root %q: %w", label, err)
	}
	defer func() { _ = dirFile.Close() }()

	dupFD, err := unix.FcntlInt(dirFile.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("safefs: dup pinned root fd for %q: %w", label, err)
	}
	return &SafeRoot{
		dirfd:    dupFD,
		rootPath: filepath.Clean(label),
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
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, unix.EXDEV) {
			return nil, pathPolicyErrorf("safefs: %q traverses symlink or escapes root: %v", rel, err)
		}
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
		return nil, pathInvalidErrorf("safefs: %q is not a regular file", rel)
	}
	if denyHardlinks {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Nlink != 1 {
			_ = f.Close()
			return nil, pathPolicyErrorf("safefs: %q rejected due to hardlink link count", rel)
		}
	}
	if opts.DenyGitMetadata && isSameAsGitConfigFD(root.dirfd, info) {
		_ = f.Close()
		return nil, pathPolicyErrorf("safefs: %q resolves to .git/config metadata", rel)
	}
	return f, nil
}

// openDirReadOnlyInRoot opens relDir relative to root's pinned dirfd using
// O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC on every component so
// symlinked or FIFO parent directories fail closed without following or blocking.
func openDirReadOnlyInRoot(root *SafeRoot, relDir string, denyGitMetadata bool) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil root")
	}
	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.closed || root.dirfd < 0 {
		return nil, os.ErrClosed
	}
	if relDir == "" || relDir == "." {
		//Why: Open "." relative to root.dirfd so the returned *os.File gets a fresh
		// open file description with its own directory offset instead of sharing root.dirfd's.
		fd, err := openatRetryEINTR(root.dirfd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(fd), root.rootPath), nil
	}
	segments, err := parseSafeRelSegments(relDir, denyGitMetadata)
	if err != nil {
		return nil, err
	}
	curFD := root.dirfd
	owned := false
	for _, seg := range segments {
		nextFD, openErr := openatRetryEINTR(curFD, seg, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC)
		if owned {
			_ = unix.Close(curFD)
		}
		if openErr != nil {
			if errors.Is(openErr, syscall.ELOOP) || errors.Is(openErr, unix.EXDEV) {
				return nil, pathPolicyErrorf("safefs: %q traverses symlink or escapes root: %v", relDir, openErr)
			}
			if errors.Is(openErr, syscall.ENOTDIR) {
				return nil, pathInvalidErrorf("safefs: %q is not a directory", relDir)
			}
			return nil, openErr
		}
		curFD = nextFD
		owned = true
	}
	return os.NewFile(uintptr(curFD), filepath.Join(root.rootPath, relDir)), nil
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

func fileNlink(info os.FileInfo) uint64 {
	if info == nil {
		return 0
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return uint64(st.Nlink)
	}
	return 0
}

func fileOwnedByCurrentUser(info os.FileInfo) bool {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		return st.Uid == uint32(os.Geteuid())
	}
	return true
}
