package security

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

func openTaskLogRoot(logDir string) (*os.Root, string, error) {
	cleanDir := filepath.Clean(logDir)
	if err := os.MkdirAll(cleanDir, 0o700); err != nil {
		return nil, "", fmt.Errorf("create task log dir: %w", err)
	}
	//Why: Pin logDir via OpenSafeOSRoot so symlink rejection and os.Root binding are verified
	// against the same pinned directory inode/handle without a close-then-reopen TOCTOU window.
	root, err := OpenSafeOSRoot(cleanDir)
	if err != nil {
		return nil, "", fmt.Errorf("open task log root %q: %w", cleanDir, err)
	}
	return root, cleanDir, nil
}

func writeTaskLogFileAtomic(logDir, fileName string, raw []byte) (string, error) {
	root, cleanDir, err := openTaskLogRoot(logDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()

	fullPath := filepath.Join(cleanDir, fileName)
	if existing, statErr := root.Lstat(fileName); statErr == nil {
		if existing.IsDir() {
			return "", fmt.Errorf("write task log %q: destination is a directory", fullPath)
		}
		if existing.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("write task log %q: refusing to overwrite symlink", fullPath)
		}
	} else if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("stat task log %q: %w", fullPath, statErr)
	}

	//Why: Write to an O_CREATE|O_EXCL temp file inside the pinned os.Root and atomically rename
	// after re-checking Lstat so pre-planted symlinks cannot redirect log writes outside logDir.
	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", fmt.Errorf("generate task log temp name: %w", err)
	}
	tmpName := "." + fileName + "." + hex.EncodeToString(randBytes[:]) + ".tmp"
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", fmt.Errorf("create temp task log %q: %w", fullPath, err)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = root.Remove(tmpName)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write task log %q: %w", fullPath, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close task log %q: %w", fullPath, err)
	}
	if existing, statErr := root.Lstat(fileName); statErr == nil {
		if existing.IsDir() || existing.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("write task log %q: refusing to overwrite non-regular entry", fullPath)
		}
	} else if !os.IsNotExist(statErr) {
		return "", fmt.Errorf("re-stat task log %q: %w", fullPath, statErr)
	}
	if err := root.Rename(tmpName, fileName); err != nil {
		return "", fmt.Errorf("commit task log %q: %w", fullPath, err)
	}
	renamed = true
	return fullPath, nil
}

func openTaskLogFileNoFollow(logDir, fileName string) (*os.File, string, error) {
	root, cleanDir, err := openTaskLogRoot(logDir)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = root.Close() }()

	fullPath := filepath.Join(cleanDir, fileName)
	if existing, statErr := root.Lstat(fileName); statErr == nil {
		if existing.IsDir() {
			return nil, "", fmt.Errorf("open task log %q: destination is a directory", fullPath)
		}
		if existing.Mode()&os.ModeSymlink != 0 {
			return nil, "", fmt.Errorf("open task log %q: refusing to follow symlink", fullPath)
		}
		if rmErr := root.Remove(fileName); rmErr != nil {
			return nil, "", fmt.Errorf("replace existing task log %q: %w", fullPath, rmErr)
		}
	} else if !os.IsNotExist(statErr) {
		return nil, "", fmt.Errorf("stat task log %q: %w", fullPath, statErr)
	}
	//Why: Use O_CREATE|O_EXCL inside the pinned os.Root so even a concurrent symlink race
	// between Lstat/Remove and OpenFile fails closed instead of truncating an arbitrary target.
	f, err := root.OpenFile(fileName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, "", fmt.Errorf("open task log %q: %w", fullPath, err)
	}
	return f, fullPath, nil
}

// OpenTaskLogReadOnly opens an existing task log file for reading without following
// symlinks or blocking on FIFOs, verifying that the target is a regular file inside
// a pinned non-symlink parent directory.
func OpenTaskLogReadOnly(logPath string) (*os.File, error) {
	cleanPath := filepath.Clean(logPath)
	if cleanPath == "" || cleanPath == "." {
		return nil, fmt.Errorf("open task log %q: empty path", logPath)
	}
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)
	//Why: Pin the parent directory via OpenSafeRoot and open with O_NOFOLLOW|O_NONBLOCK +
	// RegularOnly so a pre-planted symlink or FIFO at predictable <task_log_dir>/<id>.log
	// paths cannot redirect reads outside task_log_dir or block the control plane.
	safeRoot, err := OpenSafeRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open task log dir %q: %w", dir, err)
	}
	defer func() { _ = safeRoot.Close() }()
	return OpenReadOnlyInRoot(safeRoot, base, SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
	})
}

// RemoveTaskLogNoFollow removes a regular task log file inside a pinned non-symlink
// parent directory, refusing to delete symlinks, directories, or special files.
func RemoveTaskLogNoFollow(logPath string) error {
	cleanPath := filepath.Clean(logPath)
	if cleanPath == "" || cleanPath == "." {
		return nil
	}
	dir := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)
	root, err := OpenSafeOSRoot(dir)
	if err != nil {
		return fmt.Errorf("open task log root %q: %w", dir, err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(base)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("remove task log %q: refusing to remove non-regular entry", cleanPath)
	}
	return root.Remove(base)
}
