//go:build windows

package security

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SafeRoot wraps both a pinned Windows directory handle (for handle-based
// per-component no-reparse-point traversal via NtCreateFile) and a Go os.Root
// handle (for confined opens when RejectSymlinks is false).
type SafeRoot struct {
	mu        sync.RWMutex
	dirHandle windows.Handle
	root      *os.Root
	rootPath  string
	closed    bool
}

// OpenSafeRoot opens dir as a pinned root handle on Windows.
func OpenSafeRoot(dir string) (*SafeRoot, error) {
	if dir == "" {
		return nil, fmt.Errorf("safefs: root directory must not be empty")
	}
	cleanDir := filepath.Clean(dir)
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("safefs: open root %q: %w", cleanDir, err)
	}
	pathPtr, err := windows.UTF16PtrFromString(cleanDir)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("safefs: encode root path %q: %w", cleanDir, err)
	}
	h, err := windows.CreateFile(
		pathPtr,
		windows.FILE_LIST_DIRECTORY|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("safefs: open root handle %q: %w", cleanDir, err)
	}
	return &SafeRoot{dirHandle: h, root: root, rootPath: cleanDir}, nil
}

// Close releases the underlying root handles. Safe to call multiple times.
func (r *SafeRoot) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	var errs []error
	if r.dirHandle != 0 && r.dirHandle != windows.InvalidHandle {
		if err := windows.CloseHandle(r.dirHandle); err != nil {
			errs = append(errs, err)
		}
		r.dirHandle = windows.InvalidHandle
	}
	if r.root != nil {
		if err := r.root.Close(); err != nil {
			errs = append(errs, err)
		}
		r.root = nil
	}
	return errors.Join(errs...)
}

// OpenReadOnlyInRoot opens rel confined inside root on Windows. When RejectSymlinks
// or DenyGitMetadata is set, it walks each path segment relative to the pinned root
// directory handle via NtCreateFile with FILE_OPEN_REPARSE_POINT and verifies every
// opened handle is not a reparse point (eliminating intermediate-parent symlink/junction
// TOCTOU), plus enforces RegularOnly, hardlink count == 1, and .git/config identity guards.
func OpenReadOnlyInRoot(root *SafeRoot, rel string, opts SafeOpenOptions) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil root")
	}
	segments, err := parseSafeRelSegments(rel, opts.DenyGitMetadata)
	if err != nil {
		return nil, err
	}
	rejectSymlinks := opts.RejectSymlinks || opts.DenyGitMetadata
	denyHardlinks := opts.DenyHardlinks || opts.DenyGitMetadata

	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.closed || root.root == nil || root.dirHandle == 0 || root.dirHandle == windows.InvalidHandle {
		return nil, os.ErrClosed
	}

	var f *os.File
	if rejectSymlinks {
		leafHandle, openErr := openNoReparseStepwiseWindows(root.dirHandle, segments, rel)
		if openErr != nil {
			return nil, openErr
		}
		f = os.NewFile(uintptr(leafHandle), filepath.Join(root.rootPath, rel))
	} else {
		cleanRel := path.Join(segments...)
		f, err = root.root.Open(cleanRel)
		if err != nil {
			return nil, err
		}
	}

	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if opts.RegularOnly && !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("safefs: %q is not a regular file", rel)
	}

	var byHandle windows.ByHandleFileInformation
	if denyHardlinks || opts.DenyGitMetadata {
		if herr := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &byHandle); herr != nil {
			_ = f.Close()
			return nil, fmt.Errorf("safefs: inspect handle for %q: %w", rel, herr)
		}
	}
	if denyHardlinks && byHandle.NumberOfLinks != 1 {
		_ = f.Close()
		return nil, fmt.Errorf("safefs: %q rejected due to hardlink link count", rel)
	}
	if opts.DenyGitMetadata && isSameAsGitConfigHandle(root.dirHandle, &byHandle) {
		_ = f.Close()
		return nil, fmt.Errorf("safefs: %q resolves to .git/config metadata", rel)
	}
	return f, nil
}

// openNoReparseStepwiseWindows traverses each intermediate directory and the leaf
// relative to the pinned parent directory handle using NtCreateFile with
// FILE_OPEN_REPARSE_POINT, rejecting any reparse point (symlink or junction) on
// the opened handle itself with zero path-re-resolution TOCTOU.
func openNoReparseStepwiseWindows(rootHandle windows.Handle, segments []string, origRel string) (windows.Handle, error) {
	cur := rootHandle
	owned := false
	for _, seg := range segments[:len(segments)-1] {
		next, err := ntOpenRelativeNoReparse(
			cur,
			seg,
			windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT,
		)
		if owned {
			_ = windows.CloseHandle(cur)
		}
		if err != nil {
			return 0, err
		}
		var fi windows.ByHandleFileInformation
		if herr := windows.GetFileInformationByHandle(next, &fi); herr != nil {
			_ = windows.CloseHandle(next)
			return 0, herr
		}
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(next)
			return 0, fmt.Errorf("safefs: %q traverses symlink or reparse point", origRel)
		}
		cur = next
		owned = true
	}
	leaf := segments[len(segments)-1]
	leafHandle, err := ntOpenRelativeNoReparse(
		cur,
		leaf,
		windows.FILE_GENERIC_READ,
		windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT,
	)
	if owned {
		_ = windows.CloseHandle(cur)
	}
	if err != nil {
		return 0, err
	}
	var fi windows.ByHandleFileInformation
	if herr := windows.GetFileInformationByHandle(leafHandle, &fi); herr != nil {
		_ = windows.CloseHandle(leafHandle)
		return 0, herr
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(leafHandle)
		return 0, fmt.Errorf("safefs: %q traverses symlink or reparse point", origRel)
	}
	return leafHandle, nil
}

func ntOpenRelativeNoReparse(parent windows.Handle, name string, access, options uint32) (windows.Handle, error) {
	uName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	oa := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    uName,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var (
		h    windows.Handle
		iosb windows.IO_STATUS_BLOCK
	)
	if status := windows.NtCreateFile(
		&h,
		access,
		oa,
		&iosb,
		nil,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		windows.FILE_OPEN,
		options,
		0,
		0,
	); status != nil {
		var ntStatus windows.NTStatus
		if errors.As(status, &ntStatus) {
			return 0, ntStatus.Errno()
		}
		return 0, status
	}
	return h, nil
}

func isSameAsGitConfigHandle(rootHandle windows.Handle, target *windows.ByHandleFileInformation) bool {
	cfgHandle, err := openNoReparseStepwiseWindows(rootHandle, []string{".git", "config"}, ".git/config")
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(cfgHandle) }()
	var cfgInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(cfgHandle, &cfgInfo); err != nil {
		return false
	}
	return target.VolumeSerialNumber == cfgInfo.VolumeSerialNumber &&
		target.FileIndexHigh == cfgInfo.FileIndexHigh &&
		target.FileIndexLow == cfgInfo.FileIndexLow
}
