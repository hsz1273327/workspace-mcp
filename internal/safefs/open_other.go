//go:build !unix

package safefs

import (
	"fmt"
	"os"
)

// OpenRegularNoFollow opens a regular file inside a pinned parent os.Root while
// rejecting symlinks and non-regular files.
func OpenRegularNoFollow(filePath string) (*os.File, os.FileInfo, error) {
	root, base, err := openParentPinnedNoSymlink(filePath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: lstat %q: %w", filePath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("safefs: source file %q must be a regular non-symlink file", filePath)
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: open %q: %w", filePath, err)
	}
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: opened file %q is not a regular file", filePath)
	}
	return f, stat, nil
}
