//go:build unix

package safefs

import (
	"errors"
	"fmt"
	"os"
	"runtime"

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

// OpenRegularNoFollowOwnedByCurrentUID opens a regular non-symlink file beneath
// anchorDir, walking every intermediate directory without following symlinks,
// and verifies via kernel fstat that both the immediate parent directory (owned
// by current UID and non-group/world-writable) and the opened file (owned by
// current UID and non-group/world-writable) cannot be tampered with by other users.
func OpenRegularNoFollowOwnedByCurrentUID(anchorDir, filePath string) (*os.File, os.FileInfo, error) {
	root, base, err := openParentPinnedUnderBase(anchorDir, filePath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: open pinned parent for %q: %w", filePath, err)
	}
	var dirSt unix.Stat_t
	dirErr := unix.Fstat(int(dirFile.Fd()), &dirSt)
	runtime.KeepAlive(dirFile)
	_ = dirFile.Close()
	if dirErr != nil {
		return nil, nil, fmt.Errorf("safefs: fstat parent dir for %q: %w", filePath, dirErr)
	}
	if int(dirSt.Uid) != os.Getuid() {
		return nil, nil, fmt.Errorf("safefs: parent dir of %q is owned by uid %d, want %d", filePath, dirSt.Uid, os.Getuid())
	}
	if dirSt.Mode&0o022 != 0 {
		return nil, nil, fmt.Errorf("safefs: parent dir of %q has unsafe permissions %#o", filePath, dirSt.Mode&0o777)
	}
	f, stat, err := openLeafRegularNoFollow(root, base, filePath)
	if err != nil {
		return nil, nil, err
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: fstat uid for %q: %w", filePath, err)
	}
	runtime.KeepAlive(f)
	if int(st.Uid) != os.Getuid() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: file %q is owned by uid %d, want %d", filePath, st.Uid, os.Getuid())
	}
	//Why: Reject group/world-writable file modes even inside an owner-owned
	// parent directory so another local user cannot modify file contents in place.
	if st.Mode&0o022 != 0 {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: file %q has unsafe permissions %#o", filePath, st.Mode&0o777)
	}
	return f, stat, nil
}

// linkAcrossPinnedParents creates a hard link from srcLeaf in srcParent to
// dstLeaf in dstParent using unix.Linkat on the pinned parent directory fds so
// no multi-segment path resolution or intermediate symlink swap can occur.
func linkAcrossPinnedParents(_ *os.Root, srcParent *os.Root, _, srcLeaf string, dstParent *os.Root, _, dstLeaf string) error {
	srcDirFile, err := srcParent.Open(".")
	if err != nil {
		return fmt.Errorf("open pinned source parent dir: %w", err)
	}
	defer func() { _ = srcDirFile.Close() }()
	dstDirFile, err := dstParent.Open(".")
	if err != nil {
		return fmt.Errorf("open pinned destination parent dir: %w", err)
	}
	defer func() { _ = dstDirFile.Close() }()
	//Why: unix.Linkat with AT_SYMLINK_FOLLOW unset (flags=0) operates strictly on
	// single leaf names inside the already-pinned parent dirfds, eliminating the
	// multi-segment symlink resolution window of os.Root.Link.
	err = unix.Linkat(int(srcDirFile.Fd()), srcLeaf, int(dstDirFile.Fd()), dstLeaf, 0)
	runtime.KeepAlive(srcDirFile)
	runtime.KeepAlive(dstDirFile)
	if errors.Is(err, unix.EEXIST) {
		return os.ErrExist
	}
	return err
}
