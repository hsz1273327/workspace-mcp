package safefs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
func splitParentLeaf(rel string) (string, string, error) {
	slashed := filepath.ToSlash(rel)
	segs, err := ParseSafeRelSegments(slashed, false)
	if err != nil {
		return "", "", err
	}
	if len(segs) == 1 {
		return "", segs[0], nil
	}
	return strings.Join(segs[:len(segs)-1], "/"), segs[len(segs)-1], nil
}

func pinRelativeParent(dir *os.Root, parentRel string) (*os.Root, bool, error) {
	if parentRel == "" {
		return dir, false, nil
	}
	sub, err := OpenPinnedSubdirNoCreate(dir, parentRel)
	if err != nil {
		return nil, false, err
	}
	return sub, true, nil
}

// Test hooks for deterministic race/rollback verification in RenameNoOverwriteInRoot.
var (
	beforeRenameLinkHook      func(srcParent, dstParent *os.Root, srcLeaf, dstLeaf string)
	afterRenameLinkVerifyHook func(dstParent *os.Root, dstLeaf string) error
)

func RenameNoOverwriteInRoot(dir *os.Root, srcName, dstName string) error {
	if dir == nil {
		return fmt.Errorf("safefs: pinned root must not be nil")
	}
	//Why: os.Root.Link/Remove resolve in-root symlinks on multi-segment paths.
	// Pin both source and destination parent directories segment-by-segment,
	// hard-link strictly via single leaf names on pinned parent dirfds, verify
	// post-link inode identity (rolling back on mismatch), and unlink via leaf.
	srcDir, srcLeaf, err := splitParentLeaf(srcName)
	if err != nil {
		return fmt.Errorf("safefs: invalid staged path %q: %w", srcName, err)
	}
	dstDir, dstLeaf, err := splitParentLeaf(dstName)
	if err != nil {
		return fmt.Errorf("safefs: invalid destination path %q: %w", dstName, err)
	}
	srcParent, closeSrc, err := pinRelativeParent(dir, srcDir)
	if err != nil {
		return fmt.Errorf("safefs: pin source parent %q: %w", srcDir, err)
	}
	if closeSrc {
		defer func() { _ = srcParent.Close() }()
	}
	dstParent := srcParent
	if srcDir != dstDir {
		var closeDst bool
		dstParent, closeDst, err = pinRelativeParent(dir, dstDir)
		if err != nil {
			return fmt.Errorf("safefs: pin destination parent %q: %w", dstDir, err)
		}
		if closeDst {
			defer func() { _ = dstParent.Close() }()
		}
	}
	srcInfo, err := srcParent.Lstat(srcLeaf)
	if err != nil {
		return fmt.Errorf("safefs: lstat staged %q: %w", srcName, err)
	}
	if srcInfo.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: staged source %q is a symlink", ErrDestinationCollision, srcName)
	}
	if beforeRenameLinkHook != nil {
		beforeRenameLinkHook(srcParent, dstParent, srcLeaf, dstLeaf)
	}
	if srcDir == dstDir {
		err = srcParent.Link(srcLeaf, dstLeaf)
	} else {
		err = linkAcrossPinnedParents(dir, srcParent, srcName, srcLeaf, dstParent, dstName, dstLeaf)
	}
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrAlreadyExists, dstName)
		}
		return fmt.Errorf("safefs: link %q -> %q: %w", srcName, dstName, err)
	}
	dstInfo, statErr := dstParent.Lstat(dstLeaf)
	verifyErr := statErr
	if verifyErr == nil && (dstInfo.Mode()&os.ModeSymlink != 0 || !os.SameFile(srcInfo, dstInfo)) {
		verifyErr = fmt.Errorf("inode mismatch or symlink at %q", dstName)
	}
	if verifyErr == nil && afterRenameLinkVerifyHook != nil {
		verifyErr = afterRenameLinkVerifyHook(dstParent, dstLeaf)
	}
	if verifyErr != nil {
		if cleanupErr := dstParent.Remove(dstLeaf); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			return fmt.Errorf("%w (%s): post-link verify failed (%v); rollback remove failed (%v)", ErrResidualDestination, dstName, verifyErr, cleanupErr)
		}
		return fmt.Errorf("%w: destination %q failed post-link verification: %v", ErrDestinationCollision, dstName, verifyErr)
	}
	if err := srcParent.Remove(srcLeaf); err != nil {
		if cleanupErr := dstParent.Remove(dstLeaf); cleanupErr != nil && !errors.Is(cleanupErr, os.ErrNotExist) {
			return fmt.Errorf("%w (%s): remove staged %q failed (%v); rollback remove failed (%v)", ErrResidualDestination, dstName, srcName, err, cleanupErr)
		}
		return fmt.Errorf("safefs: remove staged %q: %w", srcName, err)
	}
	return nil
}

// OpenPinnedRoot resolves destRoot once via CanonicalDirRoot and pins the
// resulting canonical directory with segment-by-segment inode verification.
func OpenPinnedRoot(destRoot string) (*os.Root, string, error) {
	canonicalPath, canonicalInfo, err := canonicalDirRootInfo(destRoot)
	if err != nil {
		return nil, "", err
	}
	root, err := openPinnedCanonicalDir(canonicalPath)
	if err != nil {
		return nil, "", err
	}
	//Why: Confirm the pinned root inode still matches the directory observed
	// during canonicalization so concurrent directory replacement cannot decouple
	// canonicalPath (used for lock keys) from the pinned *os.Root.
	if pinnedInfo, statErr := root.Stat("."); statErr != nil || !os.SameFile(canonicalInfo, pinnedInfo) {
		_ = root.Close()
		if statErr != nil {
			return nil, "", fmt.Errorf("safefs: stat pinned root %q: %w", canonicalPath, statErr)
		}
		return nil, "", fmt.Errorf("%w: directory %q changed concurrently during pin", ErrDestinationCollision, canonicalPath)
	}
	return root, canonicalPath, nil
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
		return nil, fmt.Errorf("%w: symlink in path segment %q", ErrDestinationCollision, seg)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%w: path component %q is not a directory", ErrDestinationCollision, seg)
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

// CreatedDir records a directory created by OpenPinnedSubdirTrackedInfo along
// with its creation-time FileInfo identity for inode-verified cleanup/rollback.
type CreatedDir struct {
	Rel  string
	Info os.FileInfo
}

// OpenPinnedSubdirTracked traverses or creates relDir directly inside an already
// pinned baseRoot using inode-verified handles, returning the pinned subdirectory
// handle (never closing baseRoot) and newly created slash-separated relative dirs.
func OpenPinnedSubdirTracked(baseRoot *os.Root, relDir string) (*os.Root, []string, error) {
	cur, created, err := OpenPinnedSubdirTrackedInfo(baseRoot, relDir)
	names := make([]string, len(created))
	for i, c := range created {
		names[i] = c.Rel
	}
	return cur, names, err
}

// openPinnedSubdirAfterLstatHook is a test-only seam invoked between Lstat and OpenRoot.
var openPinnedSubdirAfterLstatHook func(cur *os.Root, seg string)

// OpenPinnedSubdirTrackedInfo creates/traverses relDir inside baseRoot while
// recording each newly created directory's Lstat identity at creation time.
func OpenPinnedSubdirTrackedInfo(baseRoot *os.Root, relDir string) (*os.Root, []CreatedDir, error) {
	if baseRoot == nil {
		return nil, nil, fmt.Errorf("safefs: pinned base root must not be nil")
	}
	cur, err := baseRoot.OpenRoot(".")
	if err != nil {
		return nil, nil, fmt.Errorf("safefs: clone pinned base root: %w", err)
	}
	if relDir == "" || relDir == "." {
		return cur, nil, nil
	}
	segs, err := ParseSafeRelSegments(relDir, true)
	if err != nil {
		_ = cur.Close()
		return nil, nil, err
	}
	var created []CreatedDir
	for i, seg := range segs {
		made := false
		fi, statErr := cur.Lstat(seg)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				mkErr := cur.Mkdir(seg, 0o755)
				if mkErr == nil {
					made = true
				} else if !errors.Is(mkErr, os.ErrExist) {
					_ = cur.Close()
					return nil, created, fmt.Errorf("safefs: mkdir %q: %w", seg, mkErr)
				}
				fi, statErr = cur.Lstat(seg)
				if statErr != nil {
					//Why: If post-mkdir Lstat fails before we have an os.FileInfo to track,
					// attempt best-effort removal of the empty directory we just created
					// and surface any removal failure so callers know a residual dir remains.
					var rmErr error
					if made {
						rmErr = cur.Remove(seg)
					}
					_ = cur.Close()
					if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
						return nil, created, fmt.Errorf("safefs: lstat %q: %w (residual created dir cleanup failed: %v)", seg, statErr, rmErr)
					}
					return nil, created, fmt.Errorf("safefs: lstat %q: %w", seg, statErr)
				}
			} else {
				_ = cur.Close()
				return nil, created, fmt.Errorf("safefs: lstat %q: %w", seg, statErr)
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, created, fmt.Errorf("%w: symlink in path segment %q", ErrDestinationCollision, seg)
		}
		if !fi.IsDir() {
			_ = cur.Close()
			return nil, created, fmt.Errorf("%w: path component %q is not a directory", ErrDestinationCollision, seg)
		}
		//Why: Record the newly created directory's Lstat identity before OpenRoot/Stat
		// so that if any subsequent step fails, callers still receive the inode-pinned
		// CreatedDir entry and can cleanly roll back the empty directory without leaking it.
		createdIdx := -1
		if made {
			createdIdx = len(created)
			created = append(created, CreatedDir{Rel: filepath.ToSlash(filepath.Join(segs[:i+1]...)), Info: fi})
		}
		if openPinnedSubdirAfterLstatHook != nil {
			openPinnedSubdirAfterLstatHook(cur, seg)
		}
		next, openErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if openErr != nil {
			return nil, created, fmt.Errorf("safefs: open pinned subdir %q: %w", seg, openErr)
		}
		openedInfo, openedStatErr := next.Stat(".")
		if openedStatErr != nil || !os.SameFile(fi, openedInfo) {
			_ = next.Close()
			if openedStatErr != nil {
				return nil, created, fmt.Errorf("safefs: stat opened subdir %q: %w", seg, openedStatErr)
			}
			return nil, created, fmt.Errorf("safefs: directory segment %q changed concurrently", seg)
		}
		if createdIdx >= 0 {
			created[createdIdx].Info = openedInfo
		}
		cur = next
	}
	return cur, created, nil
}

// OpenPinnedSubdirNoCreate traverses an existing relDir inside an already
// pinned baseRoot using inode-verified handles without creating missing
// directories or closing baseRoot.
// Why: Rollback and cleanup paths must never recreate missing directories if a
// destination subtree was altered or removed concurrently.
func OpenPinnedSubdirNoCreate(baseRoot *os.Root, relDir string) (*os.Root, error) {
	if baseRoot == nil {
		return nil, fmt.Errorf("safefs: pinned base root must not be nil")
	}
	cur, err := baseRoot.OpenRoot(".")
	if err != nil {
		return nil, fmt.Errorf("safefs: clone pinned base root: %w", err)
	}
	if relDir == "" || relDir == "." {
		return cur, nil
	}
	segs, err := ParseSafeRelSegments(relDir, true)
	if err != nil {
		_ = cur.Close()
		return nil, err
	}
	for _, seg := range segs {
		next, stepErr := descendPinnedDir(cur, seg)
		_ = cur.Close()
		if stepErr != nil {
			return nil, stepErr
		}
		cur = next
	}
	return cur, nil
}

// RemoveEmptyDirsVerifiedInRoot removes empty directories in deepest-first order
// only when each entry is still a non-symlink directory matching its creation-time
// inode. Returns an error listing any residual directories that could not be removed.
func RemoveEmptyDirsVerifiedInRoot(baseRoot *os.Root, createdDirs []CreatedDir) error {
	if baseRoot == nil || len(createdDirs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(createdDirs))
	unique := make([]CreatedDir, 0, len(createdDirs))
	for _, d := range createdDirs {
		if _, ok := seen[d.Rel]; !ok && d.Rel != "" && d.Rel != "." && d.Info != nil {
			seen[d.Rel] = struct{}{}
			unique = append(unique, d)
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		di, dj := strings.Count(unique[i].Rel, "/"), strings.Count(unique[j].Rel, "/")
		if di != dj {
			return di > dj
		}
		return unique[i].Rel > unique[j].Rel
	})
	var residual []string
	var firstErr error
	recordErr := func(rel string, err error) {
		residual = append(residual, rel)
		if firstErr == nil {
			firstErr = err
		}
	}
	for _, d := range unique {
		//Why: Pin the parent directory segment-by-segment before Lstat/Remove on
		// the single leaf name so in-root symlink swaps on intermediate segments
		// cannot redirect cleanup inside baseRoot.
		parentRel, leaf, splitErr := splitParentLeaf(d.Rel)
		if splitErr != nil {
			recordErr(d.Rel, splitErr)
			continue
		}
		parentRoot, closeParent, pinErr := pinRelativeParent(baseRoot, parentRel)
		if pinErr != nil {
			if !errors.Is(pinErr, os.ErrNotExist) {
				recordErr(d.Rel, pinErr)
			}
			continue
		}
		fi, err := parentRoot.Lstat(leaf)
		if err != nil {
			if closeParent {
				_ = parentRoot.Close()
			}
			if !errors.Is(err, os.ErrNotExist) {
				recordErr(d.Rel, err)
			}
			continue
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() || !os.SameFile(d.Info, fi) {
			if closeParent {
				_ = parentRoot.Close()
			}
			recordErr(d.Rel, fmt.Errorf("created directory %q inode changed before cleanup", d.Rel))
			continue
		}
		rmErr := parentRoot.Remove(leaf)
		if closeParent {
			_ = parentRoot.Close()
		}
		if rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			recordErr(d.Rel, rmErr)
		}
	}
	if firstErr != nil {
		return fmt.Errorf("residual directories %v: %w", residual, firstErr)
	}
	return nil
}

// RemoveEmptyDirsInRoot removes empty relative directories inside an already
// pinned baseRoot in deepest-first order without reopening baseRoot by path.

func RemoveEmptyDirsInRoot(baseRoot *os.Root, createdDirs []string) {
	if baseRoot == nil || len(createdDirs) == 0 {
		return
	}
	seen := make(map[string]struct{}, len(createdDirs))
	unique := make([]string, 0, len(createdDirs))
	for _, d := range createdDirs {
		if _, ok := seen[d]; !ok && d != "" && d != "." {
			seen[d] = struct{}{}
			unique = append(unique, d)
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		di, dj := strings.Count(unique[i], "/"), strings.Count(unique[j], "/")
		if di != dj {
			return di > dj
		}
		return unique[i] > unique[j]
	})
	for _, rel := range unique {
		_ = baseRoot.Remove(filepath.FromSlash(rel))
	}
}

// OpenPinnedDir traverses or creates relDir under an already-canonicalized
// canonicalRoot without re-resolving symlinks (rejecting any symlink swap).
func OpenPinnedDir(canonicalRoot, relDir string) (*os.Root, string, error) {
	cur, fullPath, _, err := OpenPinnedDirTracked(canonicalRoot, relDir)
	return cur, fullPath, err
}

// OpenPinnedDirTracked pins an already-canonicalized canonicalRoot directly via
// openPinnedCanonicalDir (rejecting symlinks rather than resolving them) and
// traverses or creates relDir beneath it.
func OpenPinnedDirTracked(canonicalRoot, relDir string) (*os.Root, string, []string, error) {
	clean := filepath.Clean(canonicalRoot)
	if !filepath.IsAbs(clean) || clean != canonicalRoot {
		return nil, "", nil, fmt.Errorf("safefs: canonical root %q must be clean and absolute", canonicalRoot)
	}
	//Why: Do not re-run filepath.EvalSymlinks on canonicalRoot; if the root path
	// was swapped to a symlink after initial canonicalization, openPinnedCanonicalDir
	// rejects it instead of silently following the swapped target.
	baseRoot, err := openPinnedCanonicalDir(clean)
	if err != nil {
		return nil, "", nil, err
	}
	defer func() { _ = baseRoot.Close() }()
	sub, created, err := OpenPinnedSubdirTracked(baseRoot, relDir)
	if err != nil {
		return nil, "", created, err
	}
	fullPath := clean
	if relDir != "" && relDir != "." {
		segs, _ := ParseSafeRelSegments(relDir, true)
		fullPath = filepath.Join(append([]string{clean}, segs...)...)
	}
	return sub, fullPath, created, nil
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
	root, _, err := OpenPinnedRoot(filepath.Dir(abs))
	if err != nil {
		return nil, "", err
	}
	return root, base, nil
}

// openParentPinnedUnderBase canonicalizes and pins baseDir, then descends
// relFilePath's parent segments beneath baseDir rejecting every intermediate
// symlink and concurrent inode swap.
func openParentPinnedUnderBase(baseDir, filePath string) (*os.Root, string, error) {
	cur, canonicalBase, err := OpenPinnedRoot(baseDir)
	if err != nil {
		return nil, "", err
	}
	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		_ = cur.Close()
		return nil, "", fmt.Errorf("safefs: resolve base dir %q: %w", baseDir, err)
	}
	absFile, err := filepath.Abs(filepath.Clean(filePath))
	if err != nil {
		_ = cur.Close()
		return nil, "", fmt.Errorf("safefs: resolve file path %q: %w", filePath, err)
	}
	rel, relErr := filepath.Rel(absBase, absFile)
	if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		rel, relErr = filepath.Rel(canonicalBase, absFile)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			_ = cur.Close()
			return nil, "", fmt.Errorf("safefs: source file %q escapes source root %q", filePath, baseDir)
		}
	}
	segs, err := ParseSafeRelSegments(filepath.ToSlash(rel), false)
	if err != nil {
		_ = cur.Close()
		return nil, "", err
	}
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
