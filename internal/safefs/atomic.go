package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ErrAlreadyExists is returned by RenameNoOverwrite when the destination path
// already exists on disk.
var ErrAlreadyExists = errors.New("destination path already exists")

// ErrResidualDestination is wrapped when a link succeeded, removing the staged
// source failed, and best-effort removal of the newly linked destination also
// failed—leaving a residual destination path that callers must report.
var ErrResidualDestination = errors.New("residual destination path remains after failed publish")

// ErrDestinationCollision is wrapped when a destination path component collides
// with an existing non-directory file or symlink.
var ErrDestinationCollision = errors.New("destination path collides with existing non-directory or symlink")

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
		if cleanupErr := os.Remove(dst); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			return fmt.Errorf("%w (%s): remove staged %q failed (%v); rollback remove failed (%v)", ErrResidualDestination, dst, src, err, cleanupErr)
		}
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
		if cleanupErr := dir.Remove(dstName); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			return fmt.Errorf("%w (%s): remove staged %q failed (%v); rollback remove failed (%v)", ErrResidualDestination, dstName, srcName, err, cleanupErr)
		}
		return fmt.Errorf("safefs: remove staged %q: %w", srcName, err)
	}
	return nil
}

// openPinnedCanonicalDir pins an already-canonicalized absolute directory by
// walking from the filesystem/volume root segment-by-segment, rejecting any
// symlink and confirming each opened directory's inode via os.SameFile.
// Why: Calling os.OpenRoot(rootPath) directly follows symlinks in rootPath and
// cannot detect a concurrent symlink swap after CanonicalDirRoot.
func openPinnedCanonicalDir(canonicalDir string) (*os.Root, error) {
	clean := filepath.Clean(canonicalDir)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("safefs: directory %q must be absolute", canonicalDir)
	}
	vol := filepath.VolumeName(clean)
	rootAnchor := vol + string(filepath.Separator)
	cur, err := os.OpenRoot(rootAnchor)
	if err != nil {
		return nil, fmt.Errorf("safefs: open filesystem root %q: %w", rootAnchor, err)
	}
	rel := strings.TrimPrefix(clean[len(vol):], string(filepath.Separator))
	if rel == "" {
		return cur, nil
	}
	for _, seg := range strings.Split(rel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			_ = cur.Close()
			return nil, fmt.Errorf("safefs: directory %q contains parent traversal", canonicalDir)
		}
		next, stepErr := descendPinnedDir(cur, seg)
		_ = cur.Close()
		if stepErr != nil {
			return nil, stepErr
		}
		cur = next
	}
	return cur, nil
}

// descendPinnedDir opens an existing child directory segment inside cur while
// rejecting symlinks, non-directories, and concurrent inode swaps.
func descendPinnedDir(cur *os.Root, seg string) (*os.Root, error) {
	fi, err := cur.Lstat(seg)
	if err != nil {
		return nil, fmt.Errorf("safefs: lstat %q: %w", seg, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("safefs: symlink not allowed in path segment %q", seg)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("safefs: path component %q is not a directory", seg)
	}
	next, err := cur.OpenRoot(seg)
	if err != nil {
		return nil, fmt.Errorf("safefs: open pinned subdir %q: %w", seg, err)
	}
	//Why: os.Root.OpenRoot follows symlinks inside the root; comparing Lstat
	// against next.Stat(".") via os.SameFile closes the symlink-swap TOCTOU window.
	openedInfo, statErr := next.Stat(".")
	if statErr != nil || !os.SameFile(fi, openedInfo) {
		_ = next.Close()
		if statErr != nil {
			return nil, fmt.Errorf("safefs: stat opened subdir %q: %w", seg, statErr)
		}
		return nil, fmt.Errorf("safefs: directory segment %q changed concurrently", seg)
	}
	return next, nil
}

// OpenPinnedDir traverses or creates relDir under canonicalRoot component by
// component using fd-pinned os.Root handles with inode verification, rejecting
// any symlink encountered along the path without path-based TOCTOU windows.
func OpenPinnedDir(canonicalRoot, relDir string) (*os.Root, string, error) {
	cur, fullPath, _, err := OpenPinnedDirTracked(canonicalRoot, relDir)
	return cur, fullPath, err
}

// OpenPinnedDirTracked behaves like OpenPinnedDir and additionally returns the
// slash-separated relative paths of directories newly created by this call so
// callers can remove empty created directories during rollback/cleanup.
func OpenPinnedDirTracked(canonicalRoot, relDir string) (*os.Root, string, []string, error) {
	rootPath, err := CanonicalDirRoot(canonicalRoot)
	if err != nil {
		return nil, "", nil, err
	}
	cur, err := openPinnedCanonicalDir(rootPath)
	if err != nil {
		return nil, "", nil, err
	}
	if relDir == "" || relDir == "." {
		return cur, rootPath, nil, nil
	}
	segs, err := ParseSafeRelSegments(relDir, true)
	if err != nil {
		_ = cur.Close()
		return nil, "", nil, err
	}
	fullPath := rootPath
	var created []string
	for i, seg := range segs {
		fi, statErr := cur.Lstat(seg)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				mkErr := cur.Mkdir(seg, 0o755)
				if mkErr == nil {
					created = append(created, filepath.ToSlash(filepath.Join(segs[:i+1]...)))
				} else if !errors.Is(mkErr, os.ErrExist) {
					_ = cur.Close()
					return nil, "", created, fmt.Errorf("safefs: mkdir %q: %w", seg, mkErr)
				}
				fi, statErr = cur.Lstat(seg)
				if statErr != nil {
					_ = cur.Close()
					return nil, "", created, fmt.Errorf("safefs: lstat %q: %w", seg, statErr)
				}
			} else {
				_ = cur.Close()
				return nil, "", created, fmt.Errorf("safefs: lstat %q: %w", seg, statErr)
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, "", created, fmt.Errorf("%w: symlink in path segment %q", ErrDestinationCollision, seg)
		}
		if !fi.IsDir() {
			_ = cur.Close()
			return nil, "", created, fmt.Errorf("%w: path component %q is not a directory", ErrDestinationCollision, seg)
		}
		next, openErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if openErr != nil {
			return nil, "", created, fmt.Errorf("safefs: open pinned subdir %q: %w", seg, openErr)
		}
		openedInfo, openedStatErr := next.Stat(".")
		if openedStatErr != nil || !os.SameFile(fi, openedInfo) {
			_ = next.Close()
			if openedStatErr != nil {
				return nil, "", created, fmt.Errorf("safefs: stat opened subdir %q: %w", seg, openedStatErr)
			}
			return nil, "", created, fmt.Errorf("safefs: directory segment %q changed concurrently", seg)
		}
		cur = next
		fullPath = filepath.Join(fullPath, seg)
	}
	return cur, fullPath, created, nil
}

// openParentPinnedForStandalone resolves legitimate OS ancestor symlinks (such as
// macOS /var -> /private/var or /tmp -> /private/tmp) on the parent directory via
// CanonicalDirRoot, then pins that canonical parent with inode verification.
func openParentPinnedForStandalone(filePath string) (*os.Root, string, error) {
	if filePath == "" {
		return nil, "", fmt.Errorf("safefs: invalid file path %q", filePath)
	}
	abs, err := filepath.Abs(filepath.Clean(filePath))
	if err != nil {
		return nil, "", fmt.Errorf("safefs: resolve abs path %q: %w", filePath, err)
	}
	base := filepath.Base(abs)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, "", fmt.Errorf("safefs: invalid file path %q", filePath)
	}
	parentCanonical, err := CanonicalDirRoot(filepath.Dir(abs))
	if err != nil {
		return nil, "", err
	}
	root, err := openPinnedCanonicalDir(parentCanonical)
	if err != nil {
		return nil, "", err
	}
	return root, base, nil
}

// openParentPinnedUnderBase canonicalizes and pins baseDir, then descends
// relFilePath's parent segments beneath baseDir rejecting every intermediate
// symlink and concurrent inode swap.
func openParentPinnedUnderBase(baseDir, filePath string) (*os.Root, string, error) {
	canonicalBase, err := CanonicalDirRoot(baseDir)
	if err != nil {
		return nil, "", err
	}
	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return nil, "", fmt.Errorf("safefs: resolve base dir %q: %w", baseDir, err)
	}
	absFile, err := filepath.Abs(filepath.Clean(filePath))
	if err != nil {
		return nil, "", fmt.Errorf("safefs: resolve file path %q: %w", filePath, err)
	}
	rel, relErr := filepath.Rel(absBase, absFile)
	if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		rel, relErr = filepath.Rel(canonicalBase, absFile)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return nil, "", fmt.Errorf("safefs: source file %q escapes source root %q", filePath, baseDir)
		}
	}
	segs, err := ParseSafeRelSegments(filepath.ToSlash(rel), false)
	if err != nil {
		return nil, "", err
	}
	cur, err := openPinnedCanonicalDir(canonicalBase)
	if err != nil {
		return nil, "", err
	}
	for _, seg := range segs[:len(segs)-1] {
		next, stepErr := descendPinnedDir(cur, seg)
		_ = cur.Close()
		if stepErr != nil {
			return nil, "", stepErr
		}
		cur = next
	}
	return cur, segs[len(segs)-1], nil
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
