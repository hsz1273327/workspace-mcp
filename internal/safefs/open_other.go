//go:build !unix

package safefs

import (
	"fmt"
	"os"
	"runtime"
)

// OpenRegularNoFollow opens an identity-verified regular file inside a pinned
// parent os.Root on non-Unix platforms (where O_NOFOLLOW is unavailable) while
// rejecting symlinks, non-regular files, and concurrent file-identity swaps.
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
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("safefs: source file %q must be a regular non-symlink file", origPath)
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: open %q: %w", origPath, err)
	}
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: opened file %q is not a regular file", origPath)
	}
	if !os.SameFile(fi, stat) {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: source file %q changed concurrently during open", origPath)
	}
	return f, stat, nil
}

// OpenRegularNoFollowOwnedByCurrentUID fails closed on non-Unix platforms where
// POSIX UID/mode verification is unavailable.
func OpenRegularNoFollowOwnedByCurrentUID(_, filePath string) (*os.File, os.FileInfo, error) {
	return nil, nil, fmt.Errorf("safefs: UID-owned no-follow open for %q is unsupported on %s", filePath, runtime.GOOS)
}

// linkAcrossPinnedParents fails closed on non-Unix platforms rather than falling
// back to multi-segment os.Root.Link path resolution.
func linkAcrossPinnedParents(_ *os.Root, _ *os.Root, _, _ string, _ *os.Root, _, _ string) error {
	return fmt.Errorf("%w: cross-directory pinned-parent link is unsupported on %s", ErrDestinationCollision, runtime.GOOS)
}
