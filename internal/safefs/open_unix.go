//go:build unix

package safefs

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// OpenRegularNoFollow opens a regular file without following symlinks and
// without blocking on FIFOs/named pipes, verifying via fstat that the opened
// descriptor is a regular file.
// Why: O_NOFOLLOW|O_NONBLOCK prevents symlink exfiltration and FIFO hangs during
// artifact staging.
func OpenRegularNoFollow(filePath string) (*os.File, os.FileInfo, error) {
	clean := filepath.Clean(filePath)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, nil, fmt.Errorf("safefs: invalid file path %q", filePath)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: open parent dir %q: %w", dir, err)
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: lstat %q: %w", filePath, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("safefs: symlink not allowed for source file %q", filePath)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("safefs: source file %q is not a regular file", filePath)
	}
	f, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: open %q: %w", filePath, err)
	}
	stat, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: fstat %q: %w", filePath, err)
	}
	if !stat.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, fmt.Errorf("safefs: opened file %q is not a regular file", filePath)
	}
	return f, stat, nil
}
