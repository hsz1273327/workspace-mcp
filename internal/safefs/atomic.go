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
		_ = os.Remove(dst)
		return fmt.Errorf("safefs: remove staged %q: %w", src, err)
	}
	return nil
}

// RenameNoOverwriteInRoot atomically links srcName -> dstName and removes
// srcName inside an fd-pinned os.Root, eliminating directory symlink-swap TOCTOU.
func RenameNoOverwriteInRoot(dir *os.Root, srcName, dstName string) error {
	if dir == nil {
		return fmt.Errorf("safefs: pinned root must not be nil")
	}
	if err := dir.Link(srcName, dstName); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrAlreadyExists, dstName)
		}
		return fmt.Errorf("safefs: link %q -> %q: %w", srcName, dstName, err)
	}
	if err := dir.Remove(srcName); err != nil {
		_ = dir.Remove(dstName)
		return fmt.Errorf("safefs: remove staged %q: %w", srcName, err)
	}
	return nil
}

// OpenPinnedDir traverses or creates relDir under canonicalRoot component by
// component using fd-pinned os.Root handles, rejecting any symlink encountered
// along the path without path-based TOCTOU windows.
func OpenPinnedDir(canonicalRoot, relDir string) (*os.Root, string, error) {
	rootPath, err := CanonicalDirRoot(canonicalRoot)
	if err != nil {
		return nil, "", err
	}
	cur, err := os.OpenRoot(rootPath)
	if err != nil {
		return nil, "", fmt.Errorf("safefs: open root %q: %w", rootPath, err)
	}
	if relDir == "" || relDir == "." {
		return cur, rootPath, nil
	}
	segs, err := ParseSafeRelSegments(relDir, true)
	if err != nil {
		_ = cur.Close()
		return nil, "", err
	}
	fullPath := rootPath
	for _, seg := range segs {
		fi, statErr := cur.Lstat(seg)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				if mkErr := cur.Mkdir(seg, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
					_ = cur.Close()
					return nil, "", fmt.Errorf("safefs: mkdir %q: %w", seg, mkErr)
				}
				fi, statErr = cur.Lstat(seg)
				if statErr != nil {
					_ = cur.Close()
					return nil, "", fmt.Errorf("safefs: lstat %q: %w", seg, statErr)
				}
			} else {
				_ = cur.Close()
				return nil, "", fmt.Errorf("safefs: lstat %q: %w", seg, statErr)
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, "", fmt.Errorf("safefs: symlink not allowed in path segment %q", seg)
		}
		if !fi.IsDir() {
			_ = cur.Close()
			return nil, "", fmt.Errorf("safefs: path component %q is not a directory", seg)
		}
		next, openErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if openErr != nil {
			return nil, "", fmt.Errorf("safefs: open pinned subdir %q: %w", seg, openErr)
		}
		cur = next
		fullPath = filepath.Join(fullPath, seg)
	}
	return cur, fullPath, nil
}

// EnsureDirNoSymlink creates relDir under canonicalRoot using fd-pinned traversal
// and returns the resolved directory path.
func EnsureDirNoSymlink(canonicalRoot, relDir string) (string, error) {
	pinned, fullPath, err := OpenPinnedDir(canonicalRoot, relDir)
	if err != nil {
		return "", err
	}
	_ = pinned.Close()
	return fullPath, nil
}
