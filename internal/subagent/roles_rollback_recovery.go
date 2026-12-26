package subagent

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// recoverBaselineOnSnapshotError performs a fail-closed emergency rollback from the
// baseline snapshot whenever post-run snapshot capture fails (for example, if a rogue
// subagent chmods a file to 0000 or creates more than maxSnapshotFiles entries to trigger
// a snapshot error). It restores all non-permitted baseline files, .git metadata, dirs,
// and symlinks, and sweeps newly created non-permitted entries.
func recoverBaselineOnSnapshotError(snap *WorkspaceSnapshot, repoRoot string, writableGlobs, deniedGlobs []string) *WritePolicyAudit {
	if snap == nil {
		return &WritePolicyAudit{PolicyViolation: true}
	}
	//Why: Pin repoRoot via OpenSafeOSRoot (O_NOFOLLOW + inode verification) so symlink swaps cannot redirect emergency recovery.
	// If a rogue subagent stripped owner read/exec bits on repoRoot (e.g. chmod 0000/0300),
	// temporarily elevate via a parent-pinned os.Root and install a deferred restore so early
	// errors never leave repoRoot with elevated permissions.
	rootRecoveredViaParent := false
	rootRestored := false
	defer func() {
		if rootRecoveredViaParent && !rootRestored {
			_ = chmodVerifiedRepoRootViaParent(snap, repoRoot, snap.rootMode)
		}
	}()

	root, err := security.OpenSafeOSRoot(repoRoot)
	if err != nil {
		if recoverInaccessibleRootViaParent(snap, repoRoot) {
			rootRecoveredViaParent = true
			root, err = security.OpenSafeOSRoot(repoRoot)
		}
		if err != nil {
			return &WritePolicyAudit{PolicyViolation: true}
		}
	}
	defer func() { _ = root.Close() }()
	//Why: Re-verify the opened root handle's inode against snap.rootInfo after parent-level
	// recovery so a concurrent directory swap during the Lstat-to-Chmod window fails closed.
	if snap.rootInfo != nil {
		rf, rErr := root.Open(".")
		if rErr != nil {
			return &WritePolicyAudit{PolicyViolation: true}
		}
		st, sErr := rf.Stat()
		_ = rf.Close()
		if sErr != nil || !os.SameFile(snap.rootInfo, st) {
			return &WritePolicyAudit{PolicyViolation: true}
		}
	}

	safeRoot, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return &WritePolicyAudit{PolicyViolation: true}
	}
	defer func() { _ = safeRoot.Close() }()

	tr := newRollbackTracker(root, writableGlobs, deniedGlobs, true)
	rootChanged, rootNeedsRestore := tr.prepareRootDirForRollback(snap, nil)
	if rootRecoveredViaParent {
		tr.recordViolation(".")
		rootChanged = true
		rootNeedsRestore = true
	}
	tr.recoverBaselineDirs(snap)
	tr.recoverBaselineFiles(snap, safeRoot)
	tr.recoverBaselineSymlinks(snap)
	tr.sweepUnexpectedEntries(snap, "")
	unrestoredSkipped := tr.verifyBaselineSkippedDirs(snap, repoRoot)
	if tr.restoreRootDirMode(snap, rootChanged, rootNeedsRestore) {
		rootRestored = true
	}
	tr.finalizeUnrestored(unrestoredSkipped)
	return tr.audit
}

// recoverInaccessibleRootViaParent temporarily adds owner rwx (preserving baseline bits)
// on repoRoot through a parent-pinned os.Root when a subagent stripped read/exec bits
// (e.g. chmod 0000/0300) and blocked OpenSafeOSRoot(repoRoot).
func recoverInaccessibleRootViaParent(snap *WorkspaceSnapshot, repoRoot string) bool {
	if snap == nil || !snap.rootModeSet || snap.rootInfo == nil {
		return false
	}
	return chmodVerifiedRepoRootViaParent(snap, repoRoot, snap.rootMode|0o700)
}

// chmodVerifiedRepoRootViaParent checks via a parent-pinned os.Root that baseName is a
// non-symlink directory matching snap.rootInfo before issuing Chmod.
// Why: A chmod-0000 directory cannot be opened with O_RDONLY for fchmod; parent-pinned
// Lstat + SameFile narrows exposure and callers re-verify the reopened root handle's inode.
func chmodVerifiedRepoRootViaParent(snap *WorkspaceSnapshot, repoRoot string, mode fs.FileMode) bool {
	if snap == nil || !snap.rootModeSet || snap.rootInfo == nil {
		return false
	}
	cleanRepo := filepath.Clean(repoRoot)
	parentDir := filepath.Dir(cleanRepo)
	baseName := filepath.Base(cleanRepo)
	if parentDir == "" || parentDir == cleanRepo || baseName == "" || baseName == "." || baseName == ".." {
		return false
	}
	parentRoot, err := security.OpenSafeOSRoot(parentDir)
	if err != nil {
		return false
	}
	defer func() { _ = parentRoot.Close() }()
	info, err := parentRoot.Lstat(baseName)
	if err != nil || !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
		return false
	}
	if !os.SameFile(snap.rootInfo, info) {
		return false
	}
	return parentRoot.Chmod(baseName, mode) == nil
}

func (t *rollbackTracker) recoverBaselineDirs(snap *WorkspaceSnapshot) {
	// 1. Ensure non-permitted baseline directories exist and are traversable (shallowest-first).
	baselineDirs := make([]string, 0, len(snap.dirs))
	for rel := range snap.dirs {
		baselineDirs = append(baselineDirs, rel)
	}
	sort.Slice(baselineDirs, func(i, j int) bool {
		return len(baselineDirs[i]) < len(baselineDirs[j])
	})
	for _, rel := range baselineDirs {
		if t.isPermitted(rel) {
			continue
		}
		origPerm := snap.dirs[rel]
		if origPerm == 0 {
			origPerm = 0o755
		}
		info, lerr := t.root.Lstat(rel)
		if lerr != nil {
			t.recordViolation(rel)
			if mkErr := t.root.MkdirAll(rel, origPerm.Perm()); mkErr == nil {
				_ = t.root.Chmod(rel, origPerm)
				t.recordRollback(rel)
			}
			continue
		}
		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			t.recordViolation(rel)
			if rmErr := t.root.Remove(rel); rmErr == nil {
				if mkErr := t.root.Mkdir(rel, origPerm.Perm()); mkErr == nil {
					_ = t.root.Chmod(rel, origPerm)
					t.recordRollback(rel)
				}
			}
			continue
		}
		if normalizeSnapshotMode(info.Mode()) != origPerm {
			t.recordViolation(rel)
			if chErr := t.root.Chmod(rel, origPerm); chErr == nil {
				t.recordRollback(rel)
			}
		}
	}
}

func (t *rollbackTracker) recoverBaselineFiles(snap *WorkspaceSnapshot, safeRoot *security.SafeRoot) {
	// 2. Restore all non-permitted baseline regular files (including .git metadata).
	var recoveryHashedBytes int64
	for rel, orig := range snap.files {
		if t.isPermitted(rel) {
			continue
		}
		needsRestore := false
		info, lerr := t.root.Lstat(rel)
		if lerr != nil || !info.Mode().IsRegular() || info.Mode()&fs.ModeSymlink != 0 {
			needsRestore = true
		} else {
			if normalizeSnapshotMode(info.Mode()) != orig.mode {
				needsRestore = true
			}
			sum, hashErr := hashFileInRoot(safeRoot, rel, &recoveryHashedBytes)
			if hashErr != nil || sum != orig.hash {
				needsRestore = true
			}
		}
		if !needsRestore {
			continue
		}
		t.recordViolation(rel)
		if lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			_ = t.root.Remove(rel)
		} else if lerr == nil && info.Mode().IsRegular() {
			// Ensure chmod-000 files are writable/replaceable before restoration.
			_ = t.root.Chmod(rel, 0o600)
		}
		if orig.captured {
			if restoreErr := restoreFileInRoot(t.root, rel, orig.data, orig.mode); restoreErr == nil {
				t.recordRollback(rel)
			}
		} else if lerr == nil && info.Mode().IsRegular() {
			if chErr := t.root.Chmod(rel, orig.mode); chErr == nil {
				if sum, hashErr := hashFileInRoot(safeRoot, rel, &recoveryHashedBytes); hashErr == nil && sum == orig.hash {
					t.recordRollback(rel)
				}
			}
		}
	}
}

func (t *rollbackTracker) recoverBaselineSymlinks(snap *WorkspaceSnapshot) {
	// 3. Restore all non-permitted baseline symlinks.
	for rel, origTarget := range snap.symlinks {
		if t.isPermitted(rel) {
			continue
		}
		info, lerr := t.root.Lstat(rel)
		if lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			if curTarget, rErr := t.root.Readlink(rel); rErr == nil && curTarget == origTarget {
				continue
			}
		}
		t.recordViolation(rel)
		if lerr == nil {
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				_ = removeDirTreeInRoot(t.root, rel)
			} else {
				_ = t.root.Remove(rel)
			}
		}
		if parent := path.Dir(rel); parent != "." && parent != "" {
			_ = t.root.MkdirAll(parent, 0o755)
		}
		if symErr := t.root.Symlink(origTarget, rel); symErr == nil {
			t.recordRollback(rel)
		}
	}
}

func (t *rollbackTracker) sweepUnexpectedEntries(snap *WorkspaceSnapshot, relDir string) bool {
	// 4. Best-effort sweep of newly created non-permitted entries (without snapshot cap).
	openTarget := "."
	if relDir != "" {
		openTarget = relDir
	}
	d, openErr := t.root.Open(openTarget)
	if openErr != nil {
		if relDir != "" {
			_ = t.root.Chmod(relDir, 0o700)
			d, openErr = t.root.Open(openTarget)
		}
		if openErr != nil {
			return false
		}
	}
	entries, rdErr := d.ReadDir(-1)
	_ = d.Close()
	if rdErr != nil {
		return false
	}
	hasPermitted := false
	for _, e := range entries {
		name := e.Name()
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
			//Why: Directories tracked via bounded tree digests (such as .git/objects
			// or pre-existing snapshotSkipDirs) live in snap.skippedDirs rather than
			// snap.dirs; check snap.skippedDirs before the "!existed" branch so emergency
			// recovery never recursively deletes baseline git objects or pre-existing skipped dirs.
			if _, existedSkipped := snap.skippedDirs[rel]; existedSkipped {
				continue
			}
			if _, existed := snap.dirs[rel]; !existed {
				//Why: Always descend into newly created directories (even when the
				// directory itself is permitted, e.g. docs/new under docs/**) so nested
				// disallowed entries such as docs/new/.git/config or denied globs are swept.
				if !t.isPermitted(rel) {
					_ = t.root.Chmod(rel, 0o700)
				}
				childPermitted := t.sweepUnexpectedEntries(snap, rel)
				if !t.isPermitted(rel) {
					if !childPermitted {
						// Record violation before removal so a failed Remove still
						// leaves an UnrestoredPaths entry instead of silently passing.
						t.recordViolation(rel)
						if rmErr := t.root.Remove(rel); rmErr == nil {
							t.recordRollback(rel)
						}
					} else {
						hasPermitted = true
					}
				} else {
					hasPermitted = true
				}
				continue
			}
			if _, skip := snapshotSkipDirs[strings.ToLower(name)]; skip && !strings.EqualFold(rel, ".git") {
				continue
			}
			if t.sweepUnexpectedEntries(snap, rel) {
				hasPermitted = true
			}
			continue
		}
		if e.Type()&fs.ModeSymlink != 0 {
			if _, existed := snap.symlinks[rel]; !existed {
				t.recordViolation(rel)
				if rmErr := t.root.Remove(rel); rmErr == nil {
					t.recordRollback(rel)
				}
			}
			continue
		}
		if _, existed := snap.files[rel]; !existed {
			//Why: Pre-existing non-regular entries (FIFOs, sockets) are recorded in
			// snap.other rather than snap.files; preserve them during emergency recovery.
			if _, existedOther := snap.other[rel]; existedOther {
				continue
			}
			if t.isPermitted(rel) {
				hasPermitted = true
				continue
			}
			t.recordViolation(rel)
			_ = t.root.Chmod(rel, 0o600)
			if rmErr := t.root.Remove(rel); rmErr == nil {
				t.recordRollback(rel)
			}
		}
	}
	return hasPermitted
}

func (t *rollbackTracker) verifyBaselineSkippedDirs(snap *WorkspaceSnapshot, repoRoot string) map[string]struct{} {
	// 5. Verify pre-existing skipped directories (including .git/objects) during emergency
	// recovery: remove any newly planted .git/objects/info/alternates and fail closed if
	// any non-permitted skipped subtree digest changed or became unreadable.
	if _, hadAlternates := snap.files[".git/objects/info/alternates"]; !hadAlternates {
		if info, lerr := t.root.Lstat(".git/objects/info/alternates"); lerr == nil {
			t.recordViolation(".git/objects/info/alternates")
			if info.Mode().IsRegular() {
				_ = t.root.Chmod(".git/objects/info/alternates", 0o600)
			}
			if rmErr := t.root.Remove(".git/objects/info/alternates"); rmErr == nil {
				t.recordRollback(".git/objects/info/alternates")
			}
		}
	}
	unrestoredSkipped := make(map[string]struct{})
	//Why: Recompute baseline skipped-dir digests using hashSkippedDirTreeWithNestedGit
	// (matching captureWorkspaceSnapshot) so parent skipped directories with nested .git
	// metadata (e.g. vendor + vendor/.git) produce identical digests rather than false
	// unrestored violations during emergency recovery.
	curSkippedDigests := make(map[string][32]byte, len(snap.skippedDirs))
	curSkippedErrs := make(map[string]error)
	for rel := range snap.skippedDirs {
		if strings.EqualFold(path.Base(rel), ".git") || rel == ".git/objects" {
			continue
		}
		nested := make(map[string][32]byte)
		curDigest, hashErr := hashSkippedDirTreeWithNestedGit(t.root, repoRoot, rel, &skippedDirBudget{}, nested)
		if hashErr != nil {
			curSkippedErrs[rel] = hashErr
		} else {
			curSkippedDigests[rel] = curDigest
			for nestedRel, nestedDigest := range nested {
				curSkippedDigests[nestedRel] = nestedDigest
				if _, existed := snap.skippedDirs[nestedRel]; !existed && !t.isPermitted(nestedRel) {
					t.recordViolation(nestedRel)
					unrestoredSkipped[nestedRel] = struct{}{}
				}
			}
		}
	}
	for rel, origDigest := range snap.skippedDirs {
		if t.isPermitted(rel) {
			continue
		}
		if _, hadErr := curSkippedErrs[rel]; hadErr {
			t.recordViolation(rel)
			unrestoredSkipped[rel] = struct{}{}
			continue
		}
		curDigest, ok := curSkippedDigests[rel]
		if !ok {
			var hashErr error
			curDigest, hashErr = hashSkippedDirTree(t.root, repoRoot, rel, &skippedDirBudget{})
			if hashErr != nil {
				t.recordViolation(rel)
				unrestoredSkipped[rel] = struct{}{}
				continue
			}
		}
		if curDigest != origDigest {
			t.recordViolation(rel)
			unrestoredSkipped[rel] = struct{}{}
		}
	}
	return unrestoredSkipped
}
