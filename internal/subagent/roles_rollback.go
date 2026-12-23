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

type rollbackTracker struct {
	root                 *os.Root
	audit                *WritePolicyAudit
	writableGlobs        []string
	deniedGlobs          []string
	skippedOverlapDenied []string
	violatedSet          map[string]struct{}
	rolledBackSet        map[string]struct{}
}

func newRollbackTracker(root *os.Root, writableGlobs, deniedGlobs []string, policyViolation bool) *rollbackTracker {
	return &rollbackTracker{
		root:                 root,
		audit:                &WritePolicyAudit{PolicyViolation: policyViolation},
		writableGlobs:        writableGlobs,
		deniedGlobs:          deniedGlobs,
		skippedOverlapDenied: filterSyntheticGitDeniedGlobs(deniedGlobs),
		violatedSet:          make(map[string]struct{}),
		rolledBackSet:        make(map[string]struct{}),
	}
}

func (t *rollbackTracker) recordViolation(rel string) {
	t.audit.PolicyViolation = true
	if _, dup := t.violatedSet[rel]; !dup {
		t.violatedSet[rel] = struct{}{}
		t.audit.ViolatedPaths = append(t.audit.ViolatedPaths, rel)
	}
	//Why: Clear any prior intermediate rollback mark so a subsequent failure to
	// restore the baseline entry at the same path cannot be silently suppressed.
	if _, ok := t.rolledBackSet[rel]; ok {
		delete(t.rolledBackSet, rel)
		filtered := t.audit.RolledBackPaths[:0]
		for _, p := range t.audit.RolledBackPaths {
			if p != rel {
				filtered = append(filtered, p)
			}
		}
		t.audit.RolledBackPaths = filtered
	}
}

func (t *rollbackTracker) recordRollback(rel string) {
	if _, dup := t.rolledBackSet[rel]; !dup {
		t.rolledBackSet[rel] = struct{}{}
		t.audit.RolledBackPaths = append(t.audit.RolledBackPaths, rel)
	}
}

func (t *rollbackTracker) isPermitted(rel string) bool {
	// Never permit edits to root or nested .git metadata (e.g. .git/config, sub/.git/config).
	if hasGitMetadataSegment(rel) {
		return false
	}
	if matchesRoleAnyGlob(rel, t.deniedGlobs) {
		return false
	}
	if len(t.writableGlobs) == 0 {
		return false
	}
	return matchesRoleAnyGlob(rel, t.writableGlobs)
}

func (t *rollbackTracker) isSkippedDirPermitted(rel string) bool {
	//Why: Skipped dependency trees are tracked by whole-subtree digest rather than
	// per-file snapshots. Fail closed whenever any non-synthetic denied glob overlaps
	// the subtree so nested denied_paths (e.g. vendor/secret/**) cannot be bypassed.
	if !t.isPermitted(rel) {
		return false
	}
	if len(t.skippedOverlapDenied) > 0 && overlapsRoleAnyGlob(rel+"/**", t.skippedOverlapDenied) {
		return false
	}
	return true
}

func (t *rollbackTracker) finalizeUnrestored(unrestoredSkipped map[string]struct{}) {
	for _, rel := range t.audit.ViolatedPaths {
		if _, forceUnrestored := unrestoredSkipped[rel]; forceUnrestored {
			t.audit.UnrestoredPaths = append(t.audit.UnrestoredPaths, rel)
		} else if _, ok := t.rolledBackSet[rel]; !ok {
			t.audit.UnrestoredPaths = append(t.audit.UnrestoredPaths, rel)
		}
	}
	sort.Strings(t.audit.AllowedChanges)
	sort.Strings(t.audit.ViolatedPaths)
	sort.Strings(t.audit.RolledBackPaths)
	sort.Strings(t.audit.UnrestoredPaths)
}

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

	tr := newRollbackTracker(root, writableGlobs, deniedGlobs, false)
	//Why: Two-phase root-mode rollback ensures owner rwx is temporarily present
	// before removing/restoring root-level entries (preventing EACCES if a run
	// chmodded repoRoot to 0500/0555), then restores exact snap.rootMode last.
	rootChanged, rootNeedsRestore := tr.prepareRootDirForRollback(snap, after)
	elevatedDirs := tr.prepareDirsForRollback(snap, after)
	tr.rollbackSymlinksAndNonRegular(snap, after)
	tr.rollbackRegularFiles(snap, after)
	tr.rollbackNewSkippedDirs(snap, after)
	tr.rollbackDirectories(snap, after)
	tr.restoreDeletedSymlinks(snap, after)
	unrestoredSkipped := tr.checkExistingSkippedDirs(snap, after)
	tr.restoreElevatedDirModes(snap, after, elevatedDirs)
	tr.restoreRootDirMode(snap, rootChanged, rootNeedsRestore)
	tr.finalizeUnrestored(unrestoredSkipped)

	if len(tr.audit.UnrestoredPaths) > 0 {
		return tr.audit, fmt.Errorf(
			"incomplete write-policy rollback: %d violated path(s) could not be restored (%s); rolled back: [%s]",
			len(tr.audit.UnrestoredPaths),
			strings.Join(tr.audit.UnrestoredPaths, ", "),
			strings.Join(tr.audit.RolledBackPaths, ", "),
		)
	}
	return tr.audit, nil
}

func (t *rollbackTracker) rollbackSymlinksAndNonRegular(snap, after *WorkspaceSnapshot) {
	// 1. Check created or modified symlinks FIRST (unconditionally treated as policy violations).
	// Removing planted symlinks before regular-file restoration ensures a subagent cannot
	// delete a protected regular file by replacing it with a same-named symlink.
	for rel, curTarget := range after.symlinks {
		origTarget, existed := snap.symlinks[rel]
		if existed && origTarget == curTarget {
			continue
		}
		t.recordViolation(rel)
		if rmErr := t.root.Remove(rel); rmErr == nil {
			if existed {
				//Why: Restore symlinks through the pinned os.Root instead of path-based os.Symlink.
				if symErr := t.root.Symlink(origTarget, rel); symErr == nil {
					t.recordRollback(rel)
				}
			} else {
				//Why: If the baseline had a regular file or non-regular entry at rel,
				// removing the planted symlink is only an intermediate step; rollback is
				// complete only after the baseline entry itself is restored.
				_, hadFile := snap.files[rel]
				_, hadOther := snap.other[rel]
				if !hadFile && !hadOther {
					t.recordRollback(rel)
				}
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
			t.recordViolation(rel)
			if rmErr := t.root.Remove(rel); rmErr == nil {
				_, hadFile := snap.files[rel]
				_, hadSym := snap.symlinks[rel]
				if !hadFile && !hadSym {
					t.recordRollback(rel)
				}
			}
			continue
		}
		if curMode != origMode {
			if t.isPermitted(rel) {
				t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
				continue
			}
			t.recordViolation(rel)
		}
	}
	for rel := range snap.other {
		if _, stillExists := after.other[rel]; stillExists {
			continue
		}
		if t.isPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
	}
}

func (t *rollbackTracker) rollbackRegularFiles(snap, after *WorkspaceSnapshot) {
	// 2. Check created or modified regular files.
	for rel, cur := range after.files {
		orig, existed := snap.files[rel]
		changed := !existed || orig.hash != cur.hash || orig.mode != cur.mode
		if !changed {
			continue
		}
		if t.isPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		if !existed {
			if rmErr := t.root.Remove(rel); rmErr == nil {
				t.recordRollback(rel)
			}
		} else if orig.hash == cur.hash && orig.mode != cur.mode {
			if chmodErr := t.root.Chmod(rel, orig.mode); chmodErr == nil {
				t.recordRollback(rel)
			}
		} else if orig.captured {
			if restoreErr := restoreFileInRoot(t.root, rel, orig.data, orig.mode); restoreErr == nil {
				t.recordRollback(rel)
			}
		}
	}

	// 3. Check deleted regular files (including files replaced by a symlink or directory).
	for rel, orig := range snap.files {
		if _, stillExists := after.files[rel]; stillExists {
			continue
		}
		if t.isPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		if orig.captured {
			if restoreErr := restoreFileInRoot(t.root, rel, orig.data, orig.mode); restoreErr == nil {
				t.recordRollback(rel)
			}
		}
	}
}

func (t *rollbackTracker) rollbackNewSkippedDirs(snap, after *WorkspaceSnapshot) {
	// 3b. Remove newly created skipped dependency subtrees (e.g. rogue/node_modules)
	// BEFORE removing newly created parent directories so parent removal does not fail ENOTEMPTY.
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
		if t.isSkippedDirPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		if info, lerr := t.root.Lstat(rel); errors.Is(lerr, os.ErrNotExist) {
			t.recordRollback(rel)
		} else if lerr == nil && (info.Mode()&fs.ModeSymlink != 0 || !info.IsDir()) {
			if rmErr := t.root.Remove(rel); rmErr == nil {
				t.recordRollback(rel)
			}
		} else if rmErr := removeDirTreeInRoot(t.root, rel); rmErr == nil {
			t.recordRollback(rel)
		}
	}
}

func (t *rollbackTracker) prepareRootDirForRollback(snap, after *WorkspaceSnapshot) (rootChanged, needsRestore bool) {
	if snap == nil || !snap.rootModeSet {
		return false, false
	}
	var curMode fs.FileMode
	if after != nil && after.rootModeSet {
		curMode = after.rootMode
	} else {
		f, err := t.root.Open(".")
		if err != nil {
			t.recordViolation(".")
			return true, true
		}
		st, sErr := f.Stat()
		_ = f.Close()
		if sErr != nil {
			t.recordViolation(".")
			return true, true
		}
		curMode = normalizeSnapshotMode(st.Mode())
	}
	if curMode != snap.rootMode {
		t.recordViolation(".")
		rootChanged = true
		needsRestore = true
	}
	if curMode&0o700 != 0o700 {
		// Temporarily grant owner rwx so root-level rollback operations do not fail EACCES.
		if f, err := t.root.Open("."); err == nil {
			if chErr := f.Chmod(curMode | 0o700); chErr == nil {
				needsRestore = true
			}
			_ = f.Close()
		}
	}
	return rootChanged, needsRestore
}

func (t *rollbackTracker) restoreRootDirMode(snap *WorkspaceSnapshot, rootChanged, needsRestore bool) bool {
	if snap == nil || !snap.rootModeSet || !needsRestore {
		return true
	}
	f, err := t.root.Open(".")
	if err != nil {
		//Why: Fail closed even when baseline root was unchanged (e.g. 0500) and
		// temporarily elevated to 0700; leaving repoRoot at 0700 must surface in UnrestoredPaths.
		t.recordViolation(".")
		return false
	}
	chErr := f.Chmod(snap.rootMode)
	_ = f.Close()
	if chErr != nil {
		t.recordViolation(".")
		return false
	}
	if rootChanged {
		t.recordRollback(".")
	}
	return true
}

// prepareDirsForRollback temporarily grants owner rwx on existing baseline
// directories lacking owner rwx so file, symlink, and skipped-dir rollback does
// not fail with EACCES. Returns the shallowest-first list of directories actually
// elevated so restoreElevatedDirModes can restore exact final modes deepest-first.
func (t *rollbackTracker) prepareDirsForRollback(snap, after *WorkspaceSnapshot) []string {
	if snap == nil || after == nil {
		return nil
	}
	var dirs []string
	for rel := range snap.dirs {
		curMode, ok := after.dirs[rel]
		if ok && curMode&0o700 != 0o700 {
			dirs = append(dirs, rel)
		}
	}
	sort.Slice(dirs, func(i, j int) bool {
		return strings.Count(dirs[i], "/") < strings.Count(dirs[j], "/")
	})
	var elevated []string
	for _, rel := range dirs {
		if err := t.root.Chmod(rel, after.dirs[rel]|0o700); err == nil {
			elevated = append(elevated, rel)
		}
	}
	return elevated
}

// restoreElevatedDirModes restores the intended final mode deepest-first for every
// directory temporarily elevated by prepareDirsForRollback, preserving unchanged
// read-only baseline dirs and permitted post-run read-only mode changes.
func (t *rollbackTracker) restoreElevatedDirModes(snap, after *WorkspaceSnapshot, elevated []string) {
	if snap == nil || after == nil || len(elevated) == 0 {
		return
	}
	//Why: Step 5b in rollbackDirectories skips unchanged read-only baseline dirs
	// (curPerm == origPerm) and permitted mode changes, so restore elevated dirs
	// explicitly deepest-first before restoring repoRoot mode.
	for i := len(elevated) - 1; i >= 0; i-- {
		rel := elevated[i]
		origPerm, ok := snap.dirs[rel]
		if !ok {
			continue
		}
		target := origPerm
		if curPerm, exists := after.dirs[rel]; exists && curPerm != origPerm && t.isPermitted(rel) {
			target = curPerm
		}
		if err := t.root.Chmod(rel, target); err != nil {
			//Why: Fail closed if restoring an elevated baseline directory mode fails so
			// EnforceWritePolicy surfaces rel in UnrestoredPaths instead of reporting clean.
			t.recordViolation(rel)
		}
	}
}

func (t *rollbackTracker) rollbackDirectories(snap, after *WorkspaceSnapshot) {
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
		for _, allowed := range t.audit.AllowedChanges {
			if strings.HasPrefix(allowed, prefix) {
				return true
			}
		}
		return false
	}
	for _, rel := range createdDirs {
		if t.isPermitted(rel) || isAncestorOfAllowed(rel) {
			continue
		}
		if _, wasFile := snap.files[rel]; wasFile {
			continue
		}
		if _, wasSym := snap.symlinks[rel]; wasSym {
			continue
		}
		if _, rolledSkipped := t.rolledBackSet[rel]; rolledSkipped {
			continue
		}
		if info, lerr := t.root.Lstat(rel); lerr != nil || !info.IsDir() {
			continue
		}
		t.recordViolation(rel)
		if rmErr := t.root.Remove(rel); rmErr == nil {
			t.recordRollback(rel)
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
		if t.isPermitted(rel) {
			continue
		}
		t.recordViolation(rel)
		perm := snap.dirs[rel]
		if perm == 0 {
			perm = 0o755
		}
		if mkErr := t.root.Mkdir(rel, perm); mkErr == nil {
			_ = t.root.Chmod(rel, perm)
			t.recordRollback(rel)
		} else if errors.Is(mkErr, os.ErrExist) {
			if chErr := t.root.Chmod(rel, perm); chErr == nil {
				t.recordRollback(rel)
			}
		}
	}

	// 5b. Check permission mode changes on pre-existing directories outside permitted scope.
	for rel, origPerm := range snap.dirs {
		curPerm, stillExists := after.dirs[rel]
		if !stillExists || curPerm == origPerm {
			continue
		}
		if t.isPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		if origPerm == 0 {
			origPerm = 0o755
		}
		if chErr := t.root.Chmod(rel, origPerm); chErr == nil {
			t.recordRollback(rel)
		}
	}
}

func (t *rollbackTracker) restoreDeletedSymlinks(snap, after *WorkspaceSnapshot) {
	// 6. Check deleted symlinks AFTER deleted directories are recreated so symlinks
	// inside deleted directories can be restored cleanly without ENOENT.
	for rel, origTarget := range snap.symlinks {
		if _, stillExists := after.symlinks[rel]; stillExists {
			continue
		}
		if t.isPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		if parent := path.Dir(rel); parent != "." && parent != "" {
			if mkErr := t.root.MkdirAll(parent, 0o755); mkErr != nil {
				continue
			}
		}
		// Clear any replacement directory or file planted at the former symlink path.
		if info, lerr := t.root.Lstat(rel); lerr == nil {
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				if rmErr := removeDirTreeInRoot(t.root, rel); rmErr != nil {
					continue
				}
			} else if rmErr := t.root.Remove(rel); rmErr != nil {
				continue
			}
		}
		if symErr := t.root.Symlink(origTarget, rel); symErr == nil {
			t.recordRollback(rel)
		}
	}
}

func (t *rollbackTracker) checkExistingSkippedDirs(snap, after *WorkspaceSnapshot) map[string]struct{} {
	// 7. Check pre-existing skipped dependency trees (node_modules, vendor, .venv) and .git/objects
	// via deterministic tree digests so writes inside them cannot bypass write policy.
	// (Newly created skipped trees were already removed in step 3b.)
	unrestoredSkipped := make(map[string]struct{})
	for rel, afterDigest := range after.skippedDirs {
		origDigest, existed := snap.skippedDirs[rel]
		if !existed || origDigest == afterDigest {
			continue
		}
		if t.isSkippedDirPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		//Why: Even if step 5b restored the directory's own mode (e.g. .git/objects),
		// a subtree digest mismatch cannot be rolled back and must stay unrestored.
		unrestoredSkipped[rel] = struct{}{}
	}
	for rel := range snap.skippedDirs {
		if _, stillExists := after.skippedDirs[rel]; stillExists {
			continue
		}
		if t.isSkippedDirPermitted(rel) {
			t.audit.AllowedChanges = append(t.audit.AllowedChanges, rel)
			continue
		}
		t.recordViolation(rel)
		unrestoredSkipped[rel] = struct{}{}
	}
	return unrestoredSkipped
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
