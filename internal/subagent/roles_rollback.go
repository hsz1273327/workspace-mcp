package subagent

import (
	"crypto/rand"
	"encoding/hex"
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
	//Why: Sort newly created skipped directories deepest-first so nested entries
	// (such as vendor/.git under vendor) are removed and accounted for deterministically
	// before their parent directory, avoiding map-order-dependent false UnrestoredPaths.
	var newSkippedDirs []string
	for rel := range after.skippedDirs {
		if _, existed := snap.skippedDirs[rel]; existed {
			continue
		}
		newSkippedDirs = append(newSkippedDirs, rel)
	}
	sort.Slice(newSkippedDirs, func(i, j int) bool {
		if len(newSkippedDirs[i]) != len(newSkippedDirs[j]) {
			return len(newSkippedDirs[i]) > len(newSkippedDirs[j])
		}
		return newSkippedDirs[i] < newSkippedDirs[j]
	})
	for _, rel := range newSkippedDirs {
		if isSkippedDirPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if info, lerr := root.Lstat(rel); errors.Is(lerr, os.ErrNotExist) {
			recordRollback(rel)
		} else if lerr == nil && (info.Mode()&fs.ModeSymlink != 0 || !info.IsDir()) {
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

func restoreFileInRoot(root *os.Root, relPath string, data []byte, perm fs.FileMode) error {
	if perm == 0 {
		perm = 0o644
	}
	dir := path.Dir(relPath)
	if dir != "" && dir != "." {
		cur := ""
		for _, seg := range strings.Split(dir, "/") {
			if cur == "" {
				cur = seg
			} else {
				cur = cur + "/" + seg
			}
			_ = root.Mkdir(cur, 0o755)
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := ".workspace-mcp-rb-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if dir != "" && dir != "." {
		tmpRel = dir + "/" + tmpName
	}
	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm.Perm())
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Chmod(tmpRel, perm); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	// If a rogue subagent replaced a protected file with a directory, remove that directory
	// inside the fd-pinned os.Root before atomically renaming the restored file into place.
	if info, lerr := root.Lstat(relPath); lerr == nil && info.IsDir() {
		if rmDirErr := removeDirTreeInRoot(root, relPath); rmDirErr != nil {
			_ = root.Remove(tmpRel)
			return rmDirErr
		}
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

func removeDirTreeInRoot(root *os.Root, relDir string) error {
	f, err := root.Open(relDir)
	if err != nil {
		return err
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return readErr
	}
	for _, entry := range entries {
		child := relDir + "/" + entry.Name()
		if entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
			if err := removeDirTreeInRoot(root, child); err != nil {
				return err
			}
		} else {
			if err := root.Remove(child); err != nil {
				return err
			}
		}
	}
	return root.Remove(relDir)
}
