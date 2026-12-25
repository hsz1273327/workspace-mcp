//go:build unix

package safefs

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// OpenRegularNoFollow opens a regular file without following leaf symlinks and
// without blocking on FIFOs/named pipes, verifying via kernel O_NOFOLLOW + fstat
// + os.SameFile that the opened descriptor is the exact regular file checked.
// Legitimate OS ancestor symlinks (e.g. macOS /var -> /private/var) are resolved
// on the parent directory; use OpenRegularNoFollowUnderBase when enforcing
// no-symlink containment beneath a specific source root.
func OpenRegularNoFollow(filePath string) (*os.File, os.FileInfo, error) {
	root, base, err := openParentPinnedForStandalone(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()
	return openLeafRegularNoFollow(root, base, filePath)
}

// OpenRegularNoFollowUnderBase opens a regular file under baseDir, rejecting
// any symlink in intermediate subdirectories beneath baseDir as well as the leaf.
func OpenRegularNoFollowUnderBase(baseDir, filePath string) (*os.File, os.FileInfo, error) {
	root, base, err := openParentPinnedUnderBase(baseDir, filePath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()
	return openLeafRegularNoFollow(root, base, filePath)
}

func openLeafRegularNoFollow(root *os.Root, base, origPath string) (*os.File, os.FileInfo, error) {
	fi, err := root.Lstat(base)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: lstat %q: %w", origPath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("safefs: symlink not allowed for source file %q", origPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("safefs: source file %q is not a regular file", origPath)
	}
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: open pinned parent dir for %q: %w", origPath, err)
	}
	//Why: os.Root.OpenFile converts ELOOP into in-root symlink resolution, so use
	// unix.Openat with O_NOFOLLOW directly on the pinned parent dirfd to reject
	// concurrent leaf symlink swaps atomically at the kernel boundary.
	fd, openErr := unix.Openat(int(dirFile.Fd()), base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	_ = dirFile.Close()
	if openErr != nil {
		return nil, nil, fmt.Errorf("safefs: open %q: %w", origPath, openErr)
	}
	f := os.NewFile(uintptr(fd), origPath)
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: fstat %q: %w", origPath, err)
	}
	if !stat.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: opened file %q is not a regular file", origPath)
	}
	if !os.SameFile(fi, stat) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: source file %q changed concurrently during open", origPath)
	}
	return f, stat, nil
}
