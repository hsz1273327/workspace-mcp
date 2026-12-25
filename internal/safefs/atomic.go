package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrAlreadyExists is returned by RenameNoOverwrite when the destination path
// already exists on disk.
var ErrAlreadyExists = errors.New("destination path already exists")

// RenameNoOverwrite atomically publishes src to dst without overwriting an
// existing destination file. src and dst must reside on the same filesystem.
// Why: os.Rename on POSIX silently overwrites existing files; os.Link + os.Remove
// fails atomically with EEXIST when dst already exists, preventing clobbering.
func RenameNoOverwrite(src, dst string) error {
	if err := os.Link(src, dst); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrAlreadyExists, dst)
		}
		return fmt.Errorf("safefs: link %q -> %q: %w", src, dst, err)
	}
	if err := os.Remove(src); err != nil {
		//Why: Best-effort rollback of dst if removing staging src fails so we do not
		// leave duplicate entries behind.
		_ = os.Remove(dst)
		return fmt.Errorf("safefs: remove staged %q: %w", src, err)
	}
	return nil
}

// EnsureDirNoSymlink creates relDir under canonicalRoot component by component,
// rejecting any symlink encountered along the path.
func EnsureDirNoSymlink(canonicalRoot, relDir string) (string, error) {
	root, err := CanonicalDirRoot(canonicalRoot)
	if err != nil {
		return "", err
	}
	if relDir == "" || relDir == "." {
		return root, nil
	}
	segs, err := ParseSafeRelSegments(relDir, true)
	if err != nil {
		return "", err
	}
	cur := root
	for _, seg := range segs {
		next := filepath.Join(cur, seg)
		fi, statErr := os.Lstat(next)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				if mkErr := os.Mkdir(next, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					return "", fmt.Errorf("safefs: mkdir %q: %w", next, mkErr)
				}
				fi, statErr = os.Lstat(next)
				if statErr != nil {
					return "", fmt.Errorf("safefs: lstat %q: %w", next, statErr)
				}
			} else {
				return "", fmt.Errorf("safefs: lstat %q: %w", next, statErr)
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("safefs: symlink not allowed in path %q", next)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("safefs: path component %q is not a directory", next)
		}
		cur = next
	}
	return cur, nil
}
