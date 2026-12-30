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

// OpenSafeRoot opens dir as a pinned root handle on Windows, failing closed if dir
// itself is a symlink/junction reparse point or not a directory.
func OpenSafeRoot(dir string) (*SafeRoot, error) {
	if dir == "" {
		return nil, fmt.Errorf("safefs: root directory must not be empty")
	}
	cleanDir := filepath.Clean(dir)
	pathPtr, err := windows.UTF16PtrFromString(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("safefs: encode root path %q: %w", cleanDir, err)
	}
	//Why: Open the root handle with FILE_FLAG_OPEN_REPARSE_POINT and reject reparse
	// points before opening os.Root so a symlink/junction root cannot pin outside workspace.
	h, err := windows.CreateFile(
		pathPtr,
		windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("safefs: open root handle %q: %w", cleanDir, err)
	}
	var rootFI windows.ByHandleFileInformation
	if herr := windows.GetFileInformationByHandle(h, &rootFI); herr != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("safefs: inspect root handle %q: %w", cleanDir, herr)
	}
	if rootFI.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("safefs: root %q is a symlink or reparse point", cleanDir)
	}
	if rootFI.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("safefs: root %q is not a directory", cleanDir)
	}
	root, err := os.OpenRoot(cleanDir)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("safefs: open root %q: %w", cleanDir, err)
	}
	//Why: Verify os.Root pinned the exact same non-reparse directory as dirHandle
	// to close any TOCTOU swap window between the two opens.
	rootDirFile, oerr := root.Open(".")
	if oerr != nil {
		_ = root.Close()
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("safefs: verify os.Root %q: %w", cleanDir, oerr)
	}
	var osRootFI windows.ByHandleFileInformation
	fiErr := windows.GetFileInformationByHandle(windows.Handle(rootDirFile.Fd()), &osRootFI)
	_ = rootDirFile.Close()
	if fiErr != nil || !sameWindowsFileID(&rootFI, &osRootFI) {
		_ = root.Close()
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("safefs: root %q changed during open", cleanDir)
	}
	return &SafeRoot{dirHandle: h, root: root, rootPath: cleanDir}, nil
}

// OpenSafeOSRoot opens an *os.Root verified against a non-reparse directory handle.
func OpenSafeOSRoot(dir string) (*os.Root, error) {
	safeRoot, err := OpenSafeRoot(dir)
	if err != nil {
		return nil, err
	}
	//Why: OpenSafeRoot on Windows already verified dirHandle (FILE_FLAG_OPEN_REPARSE_POINT)
	// matches safeRoot.root via sameWindowsFileID, so detaching the verified *os.Root
	// avoids a second path-based open entirely.
	safeRoot.mu.Lock()
	root := safeRoot.root
	safeRoot.root = nil
	safeRoot.mu.Unlock()
	_ = safeRoot.Close()
	if root == nil {
		return nil, fmt.Errorf("safefs: root %q unavailable", dir)
	}
	return root, nil
}

// SafeRootFromOSRoot derives a SafeRoot pinned to the exact same directory handle as
// an already-opened *os.Root without reopening by path string.
func SafeRootFromOSRoot(root *os.Root, label string) (*SafeRoot, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil os.Root")
	}
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("safefs: open pinned root %q: %w", label, err)
	}
	defer func() { _ = dirFile.Close() }()

	var dup windows.Handle
	proc := windows.CurrentProcess()
	if err := windows.DuplicateHandle(proc, windows.Handle(dirFile.Fd()), proc, &dup, 0, false, windows.DUPLICATE_SAME_ACCESS); err != nil {
		return nil, fmt.Errorf("safefs: duplicate pinned root handle for %q: %w", label, err)
	}
	return &SafeRoot{
		dirHandle: dup,
		rootPath:  filepath.Clean(label),
	}, nil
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

	var denyGitDirID *windows.ByHandleFileInformation
	if opts.DenyGitMetadata {
		denyGitDirID = lookupGitDirIDWindows(root.dirHandle)
	}

	var f *os.File
	if rejectSymlinks {
		leafHandle, openErr := openNoReparseStepwiseWindows(root.dirHandle, segments, rel, denyGitDirID)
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
		return nil, pathInvalidErrorf("safefs: %q is not a regular file", rel)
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
		return nil, pathPolicyErrorf("safefs: %q rejected due to hardlink link count", rel)
	}
	if opts.DenyGitMetadata && isSameAsGitConfigHandle(root.dirHandle, &byHandle) {
		_ = f.Close()
		return nil, pathPolicyErrorf("safefs: %q resolves to .git/config metadata", rel)
	}
	return f, nil
}

func openDirReadOnlyInRoot(root *SafeRoot, relDir string, denyGitMetadata bool) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("safefs: nil root")
	}
	root.mu.RLock()
	defer root.mu.RUnlock()
	if root.closed || root.root == nil || root.dirHandle == 0 || root.dirHandle == windows.InvalidHandle {
		return nil, os.ErrClosed
	}
	if relDir == "" || relDir == "." {
		return root.root.Open(".")
	}
	segments, err := parseSafeRelSegments(relDir, denyGitMetadata)
	if err != nil {
		return nil, err
	}
	var denyGitDirID *windows.ByHandleFileInformation
	if denyGitMetadata {
		denyGitDirID = lookupGitDirIDWindows(root.dirHandle)
	}
	cur := root.dirHandle
	owned := false
	for _, seg := range segments {
		next, openErr := ntOpenRelativeNoReparse(
			cur,
			seg,
			windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
			windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT,
		)
		if owned {
			_ = windows.CloseHandle(cur)
		}
		if openErr != nil {
			return nil, openErr
		}
		var fi windows.ByHandleFileInformation
		if herr := windows.GetFileInformationByHandle(next, &fi); herr != nil {
			_ = windows.CloseHandle(next)
			return nil, herr
		}
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			_ = windows.CloseHandle(next)
			return nil, pathPolicyErrorf("safefs: %q traverses symlink or reparse point", relDir)
		}
		if denyGitDirID != nil && sameWindowsFileID(&fi, denyGitDirID) {
			_ = windows.CloseHandle(next)
			return nil, pathPolicyErrorf("safefs: %q traverses protected .git metadata", relDir)
		}
		cur = next
		owned = true
	}
	return os.NewFile(uintptr(cur), filepath.Join(root.rootPath, relDir)), nil
}

// openNoReparseStepwiseWindows traverses each intermediate directory and the leaf
// relative to the pinned parent directory handle using NtCreateFile with
// FILE_OPEN_REPARSE_POINT, rejecting any reparse point (symlink or junction) on
// the opened handle itself with zero path-re-resolution TOCTOU.
func openNoReparseStepwiseWindows(rootHandle windows.Handle, segments []string, origRel string, denyGitDirID *windows.ByHandleFileInformation) (windows.Handle, error) {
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
			return 0, pathPolicyErrorf("safefs: %q traverses symlink or reparse point", origRel)
		}
		//Why: Reject any alternate NTFS name (e.g. 8.3 short name like GIT~1) whose
		// volume+file ID matches the repository's .git directory.
		if denyGitDirID != nil && sameWindowsFileID(&fi, denyGitDirID) {
			_ = windows.CloseHandle(next)
			return 0, pathPolicyErrorf("safefs: %q traverses protected .git metadata", origRel)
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
		return 0, pathPolicyErrorf("safefs: %q traverses symlink or reparse point", origRel)
	}
	if denyGitDirID != nil && sameWindowsFileID(&fi, denyGitDirID) {
		_ = windows.CloseHandle(leafHandle)
		return 0, pathPolicyErrorf("safefs: %q resolves to protected .git metadata", origRel)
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

func sameWindowsFileID(a, b *windows.ByHandleFileInformation) bool {
	return a != nil && b != nil &&
		a.VolumeSerialNumber == b.VolumeSerialNumber &&
		a.FileIndexHigh == b.FileIndexHigh &&
		a.FileIndexLow == b.FileIndexLow
}

func lookupGitDirIDWindows(rootHandle windows.Handle) *windows.ByHandleFileInformation {
	h, err := ntOpenRelativeNoReparse(
		rootHandle,
		".git",
		windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT,
	)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var fi windows.ByHandleFileInformation
	if herr := windows.GetFileInformationByHandle(h, &fi); herr != nil {
		return nil
	}
	return &fi
}

func isSameAsGitConfigHandle(rootHandle windows.Handle, target *windows.ByHandleFileInformation) bool {
	for _, relSegs := range [][]string{{".git", "config"}, {".git", "config.worktree"}} {
		cfgHandle, err := openNoReparseStepwiseWindows(rootHandle, relSegs, path.Join(relSegs...), nil)
		if err != nil {
			continue
		}
		var cfgInfo windows.ByHandleFileInformation
		fiErr := windows.GetFileInformationByHandle(cfgHandle, &cfgInfo)
		_ = windows.CloseHandle(cfgHandle)
		if fiErr == nil && sameWindowsFileID(target, &cfgInfo) {
			return true
		}
	}
	return false
}

func fileNlink(os.FileInfo) uint64 {
	return 0
}

func fileOwnedByCurrentUser(os.FileInfo) bool {
	return true
}
