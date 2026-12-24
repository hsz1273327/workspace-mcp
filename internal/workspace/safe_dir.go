package workspace

import (
	"fmt"
	"os"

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
	return security.OpenSafeOSRootUnderBase(rootAbs, resolvedDir)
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
