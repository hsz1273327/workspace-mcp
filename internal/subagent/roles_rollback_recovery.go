package subagent

import (
	"io/fs"
	"path"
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
	audit := &WritePolicyAudit{PolicyViolation: true}
	if snap == nil {
		return audit
	}
	//Why: Pin repoRoot via OpenSafeOSRoot (O_NOFOLLOW + inode verification) so symlink swaps cannot redirect emergency recovery.
	root, err := security.OpenSafeOSRoot(repoRoot)
	if err != nil {
		return audit
	}
	defer func() { _ = root.Close() }()
	safeRoot, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return audit
	}
	defer func() { _ = safeRoot.Close() }()

	violatedSet := make(map[string]struct{})
	rolledBackSet := make(map[string]struct{})
	recordViolation := func(rel string) {
		if _, dup := violatedSet[rel]; !dup {
			violatedSet[rel] = struct{}{}
			audit.ViolatedPaths = append(audit.ViolatedPaths, rel)
		}
	}
	recordRollback := func(rel string) {
		if _, dup := rolledBackSet[rel]; !dup {
			rolledBackSet[rel] = struct{}{}
			audit.RolledBackPaths = append(audit.RolledBackPaths, rel)
		}
	}
	isPermitted := func(rel string) bool {
		if hasGitMetadataSegment(rel) {
			return false
		}
		if matchesRoleAnyGlob(rel, deniedGlobs) {
			return false
		}
		if len(writableGlobs) == 0 {
			return false
		}
		return matchesRoleAnyGlob(rel, writableGlobs)
	}

	// 1. Ensure non-permitted baseline directories exist and are traversable (shallowest-first).
	baselineDirs := make([]string, 0, len(snap.dirs))
	for rel := range snap.dirs {
		baselineDirs = append(baselineDirs, rel)
	}
	sort.Slice(baselineDirs, func(i, j int) bool {
		return len(baselineDirs[i]) < len(baselineDirs[j])
	})
	for _, rel := range baselineDirs {
		if isPermitted(rel) {
			continue
		}
		origPerm := snap.dirs[rel]
		if origPerm == 0 {
			origPerm = 0o755
		}
		info, lerr := root.Lstat(rel)
		if lerr != nil {
			recordViolation(rel)
			if mkErr := root.MkdirAll(rel, origPerm.Perm()); mkErr == nil {
				_ = root.Chmod(rel, origPerm)
				recordRollback(rel)
			}
			continue
		}
		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			recordViolation(rel)
			if rmErr := root.Remove(rel); rmErr == nil {
				if mkErr := root.Mkdir(rel, origPerm.Perm()); mkErr == nil {
					_ = root.Chmod(rel, origPerm)
					recordRollback(rel)
				}
			}
			continue
		}
		if normalizeSnapshotMode(info.Mode()) != origPerm {
			recordViolation(rel)
			if chErr := root.Chmod(rel, origPerm); chErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 2. Restore all non-permitted baseline regular files (including .git metadata).
	for rel, orig := range snap.files {
		if isPermitted(rel) {
			continue
		}
		needsRestore := false
		info, lerr := root.Lstat(rel)
		if lerr != nil || !info.Mode().IsRegular() || info.Mode()&fs.ModeSymlink != 0 {
			needsRestore = true
		} else {
			if normalizeSnapshotMode(info.Mode()) != orig.mode {
				needsRestore = true
			}
			sum, hashErr := hashFileInRoot(safeRoot, rel)
			if hashErr != nil || sum != orig.hash {
				needsRestore = true
			}
		}
		if !needsRestore {
			continue
		}
		recordViolation(rel)
		if lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			_ = root.Remove(rel)
		} else if lerr == nil && info.Mode().IsRegular() {
			// Ensure chmod-000 files are writable/replaceable before restoration.
			_ = root.Chmod(rel, 0o600)
		}
		if orig.captured {
			if restoreErr := restoreFileInRoot(root, rel, orig.data, orig.mode); restoreErr == nil {
				recordRollback(rel)
			}
		} else if lerr == nil && info.Mode().IsRegular() {
			if chErr := root.Chmod(rel, orig.mode); chErr == nil {
				if sum, hashErr := hashFileInRoot(safeRoot, rel); hashErr == nil && sum == orig.hash {
					recordRollback(rel)
				}
			}
		}
	}

	// 3. Restore all non-permitted baseline symlinks.
	for rel, origTarget := range snap.symlinks {
		if isPermitted(rel) {
			continue
		}
		info, lerr := root.Lstat(rel)
		if lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			if curTarget, rErr := root.Readlink(rel); rErr == nil && curTarget == origTarget {
				continue
			}
		}
		recordViolation(rel)
		if lerr == nil {
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				_ = removeDirTreeInRoot(root, rel)
			} else {
				_ = root.Remove(rel)
			}
		}
		if parent := path.Dir(rel); parent != "." && parent != "" {
			_ = root.MkdirAll(parent, 0o755)
		}
		if symErr := root.Symlink(origTarget, rel); symErr == nil {
			recordRollback(rel)
		}
	}

	// 4. Best-effort sweep of newly created non-permitted entries (without snapshot cap).
	var sweep func(relDir string)
	sweep = func(relDir string) {
		openTarget := "."
		if relDir != "" {
			openTarget = relDir
		}
		d, openErr := root.Open(openTarget)
		if openErr != nil {
			if relDir != "" {
				_ = root.Chmod(relDir, 0o700)
				d, openErr = root.Open(openTarget)
			}
			if openErr != nil {
				return
			}
		}
		entries, rdErr := d.ReadDir(-1)
		_ = d.Close()
		if rdErr != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			rel := name
			if relDir != "" {
				rel = relDir + "/" + name
			}
			if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
				//Why: Directories tracked via bounded tree digests (such as .git/objects
				// or pre-existing snapshotSkipDirs) live in snap.skippedDirs rather than
				// snap.dirs; check snap.skippedDirs and .git/objects before the "!existed"
				// branch so emergency recovery never recursively deletes baseline git
				// objects or pre-existing skipped directories.
				if _, existedSkipped := snap.skippedDirs[rel]; existedSkipped {
					continue
				}
				if _, existed := snap.dirs[rel]; !existed {
					if !isPermitted(rel) {
						// Only remove whole dir if no permitted files live beneath it.
						sweep(rel)
						if rmErr := root.Remove(rel); rmErr == nil {
							recordViolation(rel)
							recordRollback(rel)
						}
					}
					continue
				}
				if _, skip := snapshotSkipDirs[strings.ToLower(name)]; skip && !strings.EqualFold(rel, ".git") {
					continue
				}
				sweep(rel)
				continue
			}
			if e.Type()&fs.ModeSymlink != 0 {
				if _, existed := snap.symlinks[rel]; !existed {
					recordViolation(rel)
					if rmErr := root.Remove(rel); rmErr == nil {
						recordRollback(rel)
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
				if isPermitted(rel) {
					continue
				}
				recordViolation(rel)
				_ = root.Chmod(rel, 0o600)
				if rmErr := root.Remove(rel); rmErr == nil {
					recordRollback(rel)
				}
			}
		}
	}
	sweep("")

	// 5. Verify pre-existing skipped directories (including .git/objects) during emergency
	// recovery: remove any newly planted .git/objects/info/alternates and fail closed if
	// any non-permitted skipped subtree digest changed or became unreadable.
	if _, hadAlternates := snap.files[".git/objects/info/alternates"]; !hadAlternates {
		if info, lerr := root.Lstat(".git/objects/info/alternates"); lerr == nil {
			recordViolation(".git/objects/info/alternates")
			if info.Mode().IsRegular() {
				_ = root.Chmod(".git/objects/info/alternates", 0o600)
			}
			if rmErr := root.Remove(".git/objects/info/alternates"); rmErr == nil {
				recordRollback(".git/objects/info/alternates")
			}
		}
	}
	unrestoredSkipped := make(map[string]struct{})
	for rel, origDigest := range snap.skippedDirs {
		if isPermitted(rel) {
			continue
		}
		curDigest, hashErr := hashSkippedDirTree(root, repoRoot, rel, &skippedDirBudget{})
		if hashErr != nil || curDigest != origDigest {
			recordViolation(rel)
			unrestoredSkipped[rel] = struct{}{}
		}
	}

	for _, rel := range audit.ViolatedPaths {
		if _, forceUnrestored := unrestoredSkipped[rel]; forceUnrestored {
			audit.UnrestoredPaths = append(audit.UnrestoredPaths, rel)
		} else if _, ok := rolledBackSet[rel]; !ok {
			audit.UnrestoredPaths = append(audit.UnrestoredPaths, rel)
		}
	}
	sort.Strings(audit.ViolatedPaths)
	sort.Strings(audit.RolledBackPaths)
	sort.Strings(audit.UnrestoredPaths)
	return audit
}
