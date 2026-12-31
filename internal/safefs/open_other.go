//go:build !unix

package safefs

import (
	"fmt"
	"os"
)

// OpenRegularNoFollow opens a regular file inside a pinned parent os.Root while
// rejecting symlinks, non-regular files, and concurrent swaps.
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

// OpenRegularNoFollowOwnedByCurrentUID falls back to OpenRegularNoFollowUnderBase on non-Unix platforms.
func OpenRegularNoFollowOwnedByCurrentUID(baseDir, filePath string) (*os.File, os.FileInfo, error) {
	return OpenRegularNoFollowUnderBase(baseDir, filePath)
}

func linkAcrossPinnedParents(dir *os.Root, _ *os.Root, srcName, _ string, _ *os.Root, dstName, _ string) error {
	return dir.Link(srcName, dstName)
}
