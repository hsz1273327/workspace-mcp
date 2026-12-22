package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// afterResolveDirHook is an optional test-only hook invoked immediately after
// PathGuard.ResolveDir to deterministically test symlink-swap TOCTOU races.
var afterResolveDirHook func()

// afterInboxResolveDirHook is an optional test-only hook invoked immediately after
// inboxGuard.ResolveDir to deterministically test ancestor symlink-swap TOCTOU races.
var afterInboxResolveDirHook func()

// beforeGitStatusExecHook is an optional test-only hook invoked immediately before
// running the git status subprocess after pinning the directory handle.
var beforeGitStatusExecHook func()

// openPinnedDir pins resolvedDir as an *os.Root by opening the workspace root first
// and descending one path segment at a time while rejecting symlinks and non-directories.
//
// Why: PathGuard.ResolveDir returns a path string; re-opening that string later via
// filepath.WalkDir or external subprocesses is vulnerable to symlink-swap TOCTOU races
// where an intermediate directory is replaced with a symlink outside the workspace.
func (s *Service) openPinnedDir(resolvedDir string) (*os.Root, error) {
	return openPinnedDirUnderRoot(s.guard.Root(), resolvedDir)
}

// openPinnedDirUnderRoot pins resolvedDir beneath rootAbs as an *os.Root by descending
// one path segment at a time while rejecting symlinks and non-directories.
func openPinnedDirUnderRoot(rootAbs, resolvedDir string) (*os.Root, error) {
	rel, err := filepath.Rel(rootAbs, resolvedDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, fmt.Errorf("directory %q escapes workspace root", resolvedDir)
	}

	cur, err := security.OpenSafeOSRoot(rootAbs)
	if err != nil {
		return nil, fmt.Errorf("open workspace root: %w", err)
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
			return nil, fmt.Errorf("directory %q contains parent traversal", resolvedDir)
		}
		info, statErr := cur.Lstat(seg)
		if statErr != nil {
			_ = cur.Close()
			return nil, fmt.Errorf("stat directory segment %q: %w", seg, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			_ = cur.Close()
			return nil, fmt.Errorf("directory %q contains symlink component %q", resolvedDir, seg)
		}
		if !info.IsDir() {
			_ = cur.Close()
			return nil, fmt.Errorf("path component %q is not a directory", seg)
		}
		next, openErr := cur.OpenRoot(seg)
		_ = cur.Close()
		if openErr != nil {
			return nil, fmt.Errorf("open directory segment %q: %w", seg, openErr)
		}
		//Why: Confirm the opened directory inode matches the Lstat'd directory to
		// close the TOCTOU window if seg was swapped between Lstat and OpenRoot.
		openedInfo, openedStatErr := next.Stat(".")
		if openedStatErr != nil || !os.SameFile(info, openedInfo) {
			_ = next.Close()
			if openedStatErr != nil {
				return nil, fmt.Errorf("stat opened directory segment %q: %w", seg, openedStatErr)
			}
			return nil, fmt.Errorf("directory %q component %q changed concurrently", resolvedDir, seg)
		}
		cur = next
	}
	return cur, nil
}

// verifyPinnedDirUnchanged re-walks resolvedDir from the workspace root without following
// symlinks and verifies it still refers to the same directory inode as pinned.
func (s *Service) verifyPinnedDirUnchanged(resolvedDir string, pinned *os.Root) error {
	pinnedInfo, err := pinned.Stat(".")
	if err != nil {
		return fmt.Errorf("stat pinned directory %q: %w", resolvedDir, err)
	}
	fresh, err := s.openPinnedDir(resolvedDir)
	if err != nil {
		return fmt.Errorf("directory %q changed concurrently: %w", resolvedDir, err)
	}
	defer func() { _ = fresh.Close() }()
	freshInfo, err := fresh.Stat(".")
	if err != nil {
		return fmt.Errorf("stat verified directory %q: %w", resolvedDir, err)
	}
	if !os.SameFile(pinnedInfo, freshInfo) {
		return fmt.Errorf("directory %q was replaced concurrently during operation", resolvedDir)
	}
	return nil
}
