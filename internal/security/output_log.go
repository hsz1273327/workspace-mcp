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
	//Why: Pin logDir via OpenSafeRoot first so a symlink at task_log_dir itself is rejected
	// before opening an os.Root handle for confined file operations.
	safeRoot, err := OpenSafeRoot(cleanDir)
	if err != nil {
		return nil, "", fmt.Errorf("verify task log dir %q: %w", cleanDir, err)
	}
	_ = safeRoot.Close()
	root, err := os.OpenRoot(cleanDir)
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
