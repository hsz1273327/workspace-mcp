package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// OpenSafeOSRootUnderBase pins targetDir beneath baseDir as an *os.Root by opening
// baseDir first and descending one path segment at a time while rejecting symlinks,
// non-directories, and concurrent inode swaps.
//
// Why: OpenSafeOSRoot only applies O_NOFOLLOW to the trailing component, so an ancestor
// symlink swap between path resolution and open can redirect the root outside baseDir.
func OpenSafeOSRootUnderBase(baseDir, targetDir string) (*os.Root, error) {
	rel, err := filepath.Rel(baseDir, targetDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("safefs: directory %q escapes base root %q", targetDir, baseDir)
	}

	cur, err := OpenSafeOSRoot(baseDir)
	if err != nil {
		return nil, fmt.Errorf("safefs: open base root %q: %w", baseDir, err)
	}
	if rel == "." || rel == "" {
		return cur, nil
	}

	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			_ = cur.Close()
			return nil, fmt.Errorf("safefs: directory %q contains parent traversal", targetDir)
		}
		info, statErr := cur.Lstat(seg)
		if statErr != nil {
			_ = cur.Close()
			return nil, fmt.Errorf("safefs: stat directory segment %q: %w", seg, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, fmt.Errorf("safefs: directory %q contains symlink component %q", targetDir, seg)
		}
		if !info.IsDir() {
			_ = cur.Close()
			return nil, fmt.Errorf("safefs: path component %q is not a directory", seg)
		}
		next, openErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if openErr != nil {
			return nil, fmt.Errorf("safefs: open directory segment %q: %w", seg, openErr)
		}
		//Why: Confirm the opened directory inode matches the Lstat'd entry to close the
		// TOCTOU window if seg was swapped between Lstat and OpenRoot.
		openedInfo, openedStatErr := next.Stat(".")
		if openedStatErr != nil || !os.SameFile(info, openedInfo) {
			_ = next.Close()
			if openedStatErr != nil {
				return nil, fmt.Errorf("safefs: stat opened directory segment %q: %w", seg, openedStatErr)
			}
			return nil, fmt.Errorf("safefs: directory %q component %q changed concurrently", targetDir, seg)
		}
		cur = next
	}
	return cur, nil
}

// OpenSafeOSRootUnderFSRoot pins an already-canonicalized absolute directory (such as
// the shared outbox root) by walking from the filesystem/volume root segment-by-segment.
func OpenSafeOSRootUnderFSRoot(targetDir string) (*os.Root, error) {
	clean := filepath.Clean(targetDir)
	if !filepath.IsAbs(clean) {
		return nil, fmt.Errorf("safefs: directory %q must be absolute", targetDir)
	}
	fsRoot := filepath.VolumeName(clean) + string(filepath.Separator)
	return OpenSafeOSRootUnderBase(fsRoot, clean)
}
