package subagent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// EnforceWritePolicy compares the post-run workspace against baseline snap, rolls back
// any created/modified/deleted file outside writableGlobs or inside deniedGlobs, and
// returns a structured WritePolicyAudit.
func EnforceWritePolicy(snap *WorkspaceSnapshot, repoRoot string, writableGlobs, deniedGlobs []string) (*WritePolicyAudit, error) {
	if snap == nil {
		return &WritePolicyAudit{}, nil
	}
	//Why: Validate policy globs fail-closed even when EnforceWritePolicy is called
	// directly outside ResolveRolePolicy so malformed deniedGlobs can never silently
	// evaluate to false (fail-open).
	for _, raw := range writableGlobs {
		if err := security.ValidateRelativeGlob(raw); err != nil {
			return &WritePolicyAudit{PolicyViolation: true}, fmt.Errorf("invalid writable_paths glob %q: %w", raw, err)
		}
	}
	for _, raw := range deniedGlobs {
		if err := security.ValidateRelativeGlobWithOptions(raw, true); err != nil {
			return &WritePolicyAudit{PolicyViolation: true}, fmt.Errorf("invalid denied_paths glob %q: %w", raw, err)
		}
	}
	// Post-run comparison only needs hashes and metadata, avoiding a second in-memory copy
	// of workspace file contents while the baseline snapshot is still held.
	after, err := captureWorkspaceSnapshot(repoRoot, false)
	if err != nil {
		audit := recoverBaselineOnSnapshotError(snap, repoRoot, writableGlobs, deniedGlobs)
		return audit, fmt.Errorf("post-run workspace snapshot: %w", err)
	}

	//Why: Pin repoRoot via OpenSafeOSRoot (O_NOFOLLOW + inode verification) so symlink swaps cannot redirect rollback writes.
	root, err := security.OpenSafeOSRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repo root for rollback: %w", err)
	}
	defer func() { _ = root.Close() }()

	audit := &WritePolicyAudit{}
	violatedSet := make(map[string]struct{})
	rolledBackSet := make(map[string]struct{})
	recordViolation := func(rel string) {
		audit.PolicyViolation = true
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
		// Never permit edits to root or nested .git metadata (e.g. .git/config, sub/.git/config).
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

	// 1. Check created or modified symlinks FIRST (unconditionally treated as policy violations).
	// Removing planted symlinks before regular-file restoration ensures a subagent cannot
	// delete a protected regular file by replacing it with a same-named symlink.
	for rel, curTarget := range after.symlinks {
		origTarget, existed := snap.symlinks[rel]
		if existed && origTarget == curTarget {
			continue
		}
		recordViolation(rel)
		if rmErr := root.Remove(rel); rmErr == nil {
			if existed {
				//Why: Restore symlinks through the pinned os.Root instead of path-based os.Symlink.
				if symErr := root.Symlink(origTarget, rel); symErr == nil {
					recordRollback(rel)
				}
			} else {
				recordRollback(rel)
			}
		}
	}

	// 1b. Check created, modified, or deleted non-regular files (FIFOs, sockets, devices).
	//Why: Newly created non-regular entries are unconditionally violations; deletions or
	// mode/type changes of baseline non-regular entries outside writable_paths must also
	// be recorded as violations and fail closed in UnrestoredPaths.
	for rel, curMode := range after.other {
		origMode, existed := snap.other[rel]
		if !existed {
			recordViolation(rel)
			if rmErr := root.Remove(rel); rmErr == nil {
				recordRollback(rel)
			}
			continue
		}
		if curMode != origMode {
			if isPermitted(rel) {
				audit.AllowedChanges = append(audit.AllowedChanges, rel)
				continue
			}
			recordViolation(rel)
		}
	}
	for rel := range snap.other {
		if _, stillExists := after.other[rel]; stillExists {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
	}

	// 2. Check created or modified regular files.
	for rel, cur := range after.files {
		orig, existed := snap.files[rel]
		changed := !existed || orig.hash != cur.hash || orig.mode != cur.mode
		if !changed {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if !existed {
			if rmErr := root.Remove(rel); rmErr == nil {
				recordRollback(rel)
			}
		} else if orig.hash == cur.hash && orig.mode != cur.mode {
			if chmodErr := root.Chmod(rel, orig.mode); chmodErr == nil {
				recordRollback(rel)
			}
		} else if orig.captured {
			if restoreErr := restoreFileInRoot(root, rel, orig.data, orig.mode); restoreErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 3. Check deleted regular files (including files replaced by a symlink or directory).
	for rel, orig := range snap.files {
		if _, stillExists := after.files[rel]; stillExists {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if orig.captured {
			if restoreErr := restoreFileInRoot(root, rel, orig.data, orig.mode); restoreErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 3b. Remove newly created skipped dependency subtrees (e.g. rogue/node_modules)
	// BEFORE removing newly created parent directories so parent removal does not fail ENOTEMPTY.
	//Why: Skipped dependency trees are tracked by whole-subtree digest rather than
	// per-file snapshots. Fail closed whenever any non-synthetic denied glob overlaps
	// the subtree so nested denied_paths (e.g. vendor/secret/**) cannot be bypassed.
	skippedOverlapDenied := filterSyntheticGitDeniedGlobs(deniedGlobs)
	isSkippedDirPermitted := func(rel string) bool {
		if !isPermitted(rel) {
			return false
		}
		if len(skippedOverlapDenied) > 0 && overlapsRoleAnyGlob(rel+"/**", skippedOverlapDenied) {
			return false
		}
		return true
	}
	for rel := range after.skippedDirs {
		if _, existed := snap.skippedDirs[rel]; existed {
			continue
		}
		if isSkippedDirPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if info, lerr := root.Lstat(rel); lerr == nil && (info.Mode()&fs.ModeSymlink != 0 || !info.IsDir()) {
			if rmErr := root.Remove(rel); rmErr == nil {
				recordRollback(rel)
			}
		} else if rmErr := removeDirTreeInRoot(root, rel); rmErr == nil {
			recordRollback(rel)
		}
	}

	// 4. Check created directories outside permitted scope (remove deepest-first).
	var createdDirs []string
	for rel := range after.dirs {
		if _, existed := snap.dirs[rel]; !existed {
			createdDirs = append(createdDirs, rel)
		}
	}
	sort.Slice(createdDirs, func(i, j int) bool {
		return len(createdDirs[i]) > len(createdDirs[j])
	})
	isAncestorOfAllowed := func(dirRel string) bool {
		prefix := dirRel + "/"
		for _, allowed := range audit.AllowedChanges {
			if strings.HasPrefix(allowed, prefix) {
				return true
			}
		}
		return false
	}
	for _, rel := range createdDirs {
		if isPermitted(rel) || isAncestorOfAllowed(rel) {
			continue
		}
		// Skip paths that were originally regular files or symlinks (already restored above).
		if _, wasFile := snap.files[rel]; wasFile {
			continue
		}
		if _, wasSym := snap.symlinks[rel]; wasSym {
			continue
		}
		if _, rolledSkipped := rolledBackSet[rel]; rolledSkipped {
			continue
		}
		if info, lerr := root.Lstat(rel); lerr != nil || !info.IsDir() {
			continue
		}
		recordViolation(rel)
		if rmErr := root.Remove(rel); rmErr == nil {
			recordRollback(rel)
		}
	}

	// 5. Check deleted directories outside permitted scope (recreate shallowest-first).
	var deletedDirs []string
	for rel := range snap.dirs {
		if _, stillExists := after.dirs[rel]; !stillExists {
			deletedDirs = append(deletedDirs, rel)
		}
	}
	sort.Slice(deletedDirs, func(i, j int) bool {
		return len(deletedDirs[i]) < len(deletedDirs[j])
	})
	for _, rel := range deletedDirs {
		if isPermitted(rel) {
			continue
		}
		recordViolation(rel)
		perm := snap.dirs[rel]
		if perm == 0 {
			perm = 0o755
		}
		if mkErr := root.Mkdir(rel, perm); mkErr == nil {
			_ = root.Chmod(rel, perm)
			recordRollback(rel)
		} else if errors.Is(mkErr, os.ErrExist) {
			if chErr := root.Chmod(rel, perm); chErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 5b. Check permission mode changes on pre-existing directories outside permitted scope.
	for rel, origPerm := range snap.dirs {
		curPerm, stillExists := after.dirs[rel]
		if !stillExists || curPerm == origPerm {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if origPerm == 0 {
			origPerm = 0o755
		}
		if chErr := root.Chmod(rel, origPerm); chErr == nil {
			recordRollback(rel)
		}
	}

	// 6. Check deleted symlinks AFTER deleted directories are recreated so symlinks
	// inside deleted directories can be restored cleanly without ENOENT.
	for rel, origTarget := range snap.symlinks {
		if _, stillExists := after.symlinks[rel]; stillExists {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if parent := path.Dir(rel); parent != "." && parent != "" {
			if mkErr := root.MkdirAll(parent, 0o755); mkErr != nil {
				continue
			}
		}
		// Clear any replacement directory or file planted at the former symlink path.
		if info, lerr := root.Lstat(rel); lerr == nil {
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				if rmErr := removeDirTreeInRoot(root, rel); rmErr != nil {
					continue
				}
			} else {
				if rmErr := root.Remove(rel); rmErr != nil {
					continue
				}
			}
		}
		if symErr := root.Symlink(origTarget, rel); symErr == nil {
			recordRollback(rel)
		}
	}

	// 7. Check pre-existing skipped dependency trees (node_modules, vendor, .venv) and .git/objects
	// via deterministic tree digests so writes inside them cannot bypass write policy.
	// (Newly created skipped trees were already removed in step 3b.)
	unrestoredSkipped := make(map[string]struct{})
	for rel, afterDigest := range after.skippedDirs {
		origDigest, existed := snap.skippedDirs[rel]
		if !existed {
			continue
		}
		if origDigest == afterDigest {
			continue
		}
		if isSkippedDirPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		//Why: Even if step 5b restored the directory's own mode (e.g. .git/objects),
		// a subtree digest mismatch cannot be rolled back and must stay unrestored.
		unrestoredSkipped[rel] = struct{}{}
	}
	for rel := range snap.skippedDirs {
		if _, stillExists := after.skippedDirs[rel]; stillExists {
			continue
		}
		if isSkippedDirPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		unrestoredSkipped[rel] = struct{}{}
	}

	for _, rel := range audit.ViolatedPaths {
		if _, forceUnrestored := unrestoredSkipped[rel]; forceUnrestored {
			audit.UnrestoredPaths = append(audit.UnrestoredPaths, rel)
		} else if _, ok := rolledBackSet[rel]; !ok {
			audit.UnrestoredPaths = append(audit.UnrestoredPaths, rel)
		}
	}

	sort.Strings(audit.AllowedChanges)
	sort.Strings(audit.ViolatedPaths)
	sort.Strings(audit.RolledBackPaths)
	sort.Strings(audit.UnrestoredPaths)
	if len(audit.UnrestoredPaths) > 0 {
		return audit, fmt.Errorf(
			"incomplete write-policy rollback: %d violated path(s) could not be restored (%s); rolled back: [%s]",
			len(audit.UnrestoredPaths),
			strings.Join(audit.UnrestoredPaths, ", "),
			strings.Join(audit.RolledBackPaths, ", "),
		)
	}
	return audit, nil
}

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
