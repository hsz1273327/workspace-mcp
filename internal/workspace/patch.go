package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// MaxPatchBytes is the maximum allowed raw unified diff size (2 MiB).
	MaxPatchBytes = 2 * 1024 * 1024
	// MaxPatchFiles is the maximum number of files that may be modified in a single patch.
	MaxPatchFiles = 50
	// MaxPatchFileBytes is the maximum allowed size (before or after patching) of any single file (5 MiB).
	MaxPatchFileBytes = 5 * 1024 * 1024
	// MaxPatchHunksPerFile bounds hunks per file to prevent CPU amplification on adversarial patches.
	MaxPatchHunksPerFile = 200
	// MaxPatchTotalHunks bounds aggregate hunks across all files in a single patch.
	MaxPatchTotalHunks = 500
	// maxFuzzyLineComparisons hard-caps total KMP line comparisons across all fuzzy hunk
	// relocations in a single file so adversarial periodic files cannot amplify CPU.
	maxFuzzyLineComparisons = 5_000_000
)

// ApplyPatchFileSummary describes the per-file outcome of apply_patch.
type ApplyPatchFileSummary struct {
	Path         string `json:"path"`
	Operation    string `json:"operation"` // "create", "modify", or "delete"
	Hunks        int    `json:"hunks"`
	LinesAdded   int    `json:"lines_added"`
	LinesRemoved int    `json:"lines_removed"`
	SizeBytes    int64  `json:"size_bytes"`
}

// ApplyPatchResult is returned by Service.ApplyPatch.
type ApplyPatchResult struct {
	WorkDir      string                  `json:"work_dir"`
	Project      string                  `json:"project,omitempty"`
	Alias        string                  `json:"alias,omitempty"`
	DryRun       bool                    `json:"dry_run"`
	Files        []ApplyPatchFileSummary `json:"files"`
	TotalAdded   int                     `json:"total_added"`
	TotalRemoved int                     `json:"total_removed"`
}

type patchOp string

const (
	patchOpCreate patchOp = "create"
	patchOpModify patchOp = "modify"
	patchOpDelete patchOp = "delete"
)

type diffLineKind byte

const (
	diffContext diffLineKind = ' '
	diffDelete  diffLineKind = '-'
	diffAdd     diffLineKind = '+'
)

type diffLine struct {
	kind diffLineKind
	text string
}

type diffHunk struct {
	oldStart        int
	oldCount        int
	newStart        int
	newCount        int
	lines           []diffLine
	oldNoNewlineEOF bool
	newNoNewlineEOF bool
}

type filePatch struct {
	op      patchOp
	relPath string
	hunks   []diffHunk
}

type stagedFilePatch struct {
	relPath      string
	op           patchOp
	origBytes    []byte
	origMode     fs.FileMode
	newBytes     []byte
	hunks        int
	linesAdded   int
	linesRemoved int
}

// ApplyPatch parses a standard Unified Diff natively via go-gitdiff, validates all hunks and security boundaries
// in memory inside an fd-pinned os.Root confined to workDir, and atomically applies the
// changes (or returns a preview summary when dryRun is true).
func (s *Service) ApplyPatch(workDir, patchText string, dryRun bool) (*ApplyPatchResult, error) {
	if strings.TrimSpace(workDir) == "" {
		return nil, newPatchInvalidInputError("work_dir is required")
	}
	if len(patchText) == 0 {
		return nil, newPatchParseError("patch cannot be empty")
	}
	if len(patchText) > MaxPatchBytes {
		return nil, newPatchInvalidInputErrorf("patch size %d bytes exceeds maximum allowed %d bytes", len(patchText), MaxPatchBytes)
	}

	resolvedDir, err := s.guard.Resolve(workDir)
	if err != nil {
		return nil, wrapPatchWorkDirResolveError(workDir, err)
	}
	proj := s.guard.ProjectID(resolvedDir)
	if proj == "" {
		return nil, newPatchInvalidInputErrorf("work_dir %q must target a <host>/<owner>/<repo> repository", workDir)
	}
	if relFromRoot, relErr := filepath.Rel(s.guard.Root(), resolvedDir); relErr == nil && security.HasGitMetadataSegment(relFromRoot) {
		return nil, newPatchPolicyError(fmt.Sprintf("refusing to apply patch inside .git metadata directory %q", workDir), nil)
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("stat work_dir %q: %w", workDir, err)
	}
	if !dirInfo.IsDir() {
		return nil, newPatchInvalidInputErrorf("work_dir %q is not a directory", workDir)
	}

	parsed, err := parseUnifiedDiff(patchText)
	if err != nil {
		return nil, err
	}
	if len(parsed) == 0 {
		return nil, newPatchParseError("patch contains no file operations")
	}
	if len(parsed) > MaxPatchFiles {
		return nil, newPatchInvalidInputErrorf("patch modifies %d files, exceeding maximum of %d files", len(parsed), MaxPatchFiles)
	}

	//Why: Walk from the trusted workspace root segment-by-segment before deriving SafeRoot
	// from the exact same pinned fd so neither an ancestor symlink swap nor a swap between
	// two path opens can redirect ApplyPatch outside workspace.root.
	root, err := security.OpenSafeOSRootUnderBase(s.guard.Root(), resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("open workspace root %q: %w", workDir, err)
	}
	defer func() { _ = root.Close() }()

	safeRoot, err := security.SafeRootFromOSRoot(root, resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("open safe workspace root %q: %w", workDir, err)
	}
	defer func() { _ = safeRoot.Close() }()

	seenPaths := make(map[string]struct{}, len(parsed))
	parentDirs := make(map[string]struct{}, len(parsed))
	staged := make([]stagedFilePatch, 0, len(parsed))
	for _, fp := range parsed {
		if err := checkBatchPathCollision("patch", fp.relPath, seenPaths, parentDirs); err != nil {
			return nil, err
		}

		st, err := stageFilePatch(root, safeRoot, fp)
		if err != nil {
			return nil, err
		}
		staged = append(staged, st)
	}

	if !dryRun {
		if err := commitStagedPatches(root, staged); err != nil {
			return nil, err
		}
	}

	relWorkDir, relErr := filepath.Rel(s.guard.Root(), resolvedDir)
	if relErr != nil {
		relWorkDir = resolvedDir
	}

	summaries := make([]ApplyPatchFileSummary, 0, len(staged))
	totalAdded := 0
	totalRemoved := 0
	for _, st := range staged {
		summaries = append(summaries, ApplyPatchFileSummary{
			Path:         st.relPath,
			Operation:    string(st.op),
			Hunks:        st.hunks,
			LinesAdded:   st.linesAdded,
			LinesRemoved: st.linesRemoved,
			SizeBytes:    int64(len(st.newBytes)),
		})
		totalAdded += st.linesAdded
		totalRemoved += st.linesRemoved
	}

	return &ApplyPatchResult{
		WorkDir:      filepath.ToSlash(relWorkDir),
		Project:      proj,
		Alias:        s.safeAlias(proj),
		DryRun:       dryRun,
		Files:        summaries,
		TotalAdded:   totalAdded,
		TotalRemoved: totalRemoved,
	}, nil
}

// checkBatchPathCollision enforces duplicate-target and file/directory hierarchy
// conflict detection (e.g. creating "a" and "a/b" in the same atomic batch) so
// dry_run and commit reject colliding batches identically.
func checkBatchPathCollision(opName, relPath string, seenPaths, parentDirs map[string]struct{}) error {
	//Why: Fold case after slash normalization so case-insensitive filesystems (macOS/Windows)
	// cannot stage colliding targets such as Foo.go and foo.go in the same atomic batch.
	canonKey := strings.ToLower(path.Clean(filepath.ToSlash(relPath)))
	if _, dup := seenPaths[canonKey]; dup {
		return newPatchInvalidInputErrorf("%s targets %q more than once", opName, relPath)
	}
	if _, isParent := parentDirs[canonKey]; isParent {
		return newPatchInvalidInputErrorf("%s path conflict: %q is a parent directory of another operation", opName, relPath)
	}
	for anc := path.Dir(canonKey); anc != "." && anc != "/"; anc = path.Dir(anc) {
		if _, isFile := seenPaths[anc]; isFile {
			return newPatchInvalidInputErrorf("%s path conflict: %q conflicts with file %q in the same batch", opName, relPath, anc)
		}
		parentDirs[anc] = struct{}{}
	}
	seenPaths[canonKey] = struct{}{}
	return nil
}

func stageFilePatch(root *os.Root, safeRoot *security.SafeRoot, fp filePatch) (stagedFilePatch, error) {
	if err := rejectSymlinksInChain(root, fp.relPath); err != nil {
		return stagedFilePatch{}, err
	}

	switch fp.op {
	case patchOpCreate:
		if _, err := root.Lstat(fp.relPath); err == nil {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("cannot create %q: file already exists", fp.relPath)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return stagedFilePatch{}, fmt.Errorf("lstat %q: %w", fp.relPath, err)
		}
		newBytes, added, removed, err := applyHunksToBytes(fp.relPath, nil, fp.hunks, true)
		if err != nil {
			return stagedFilePatch{}, err
		}
		if len(newBytes) > MaxPatchFileBytes {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("created file %q size %d bytes exceeds maximum %d bytes", fp.relPath, len(newBytes), MaxPatchFileBytes)
		}
		return stagedFilePatch{
			relPath:      fp.relPath,
			op:           patchOpCreate,
			origMode:     0o644,
			newBytes:     newBytes,
			hunks:        len(fp.hunks),
			linesAdded:   added,
			linesRemoved: removed,
		}, nil

	case patchOpDelete:
		origBytes, origMode, err := readRegularFileFromRoot(safeRoot, fp.relPath)
		if err != nil {
			return stagedFilePatch{}, err
		}
		// If hunks are provided on a delete patch, validate them against the file contents
		// so stale delete patches fail safely.
		var removed int
		if len(fp.hunks) > 0 {
			newBytes, added, rem, err := applyHunksToBytes(fp.relPath, origBytes, fp.hunks, false)
			if err != nil {
				return stagedFilePatch{}, err
			}
			if added > 0 || len(newBytes) != 0 {
				return stagedFilePatch{}, newPatchContextMismatchErrorf("delete patch for %q does not remove all file contents", fp.relPath)
			}
			removed = rem
		} else if len(origBytes) != 0 {
			//Why: Zero-hunk git delete patches ("deleted file mode" without hunks) only represent
			// empty-file deletions;
			// fail closed on non-empty files so truncated or malformed diffs cannot cause
			// unverified data loss.
			return stagedFilePatch{}, newPatchContextMismatchErrorf("delete patch for non-empty file %q requires hunks", fp.relPath)
		}
		return stagedFilePatch{
			relPath:      fp.relPath,
			op:           patchOpDelete,
			origBytes:    origBytes,
			origMode:     origMode,
			hunks:        len(fp.hunks),
			linesRemoved: removed,
		}, nil

	case patchOpModify:
		if len(fp.hunks) == 0 {
			return stagedFilePatch{}, newPatchParseErrorf("modify patch for %q contains no hunks", fp.relPath)
		}
		origBytes, origMode, err := readRegularFileFromRoot(safeRoot, fp.relPath)
		if err != nil {
			return stagedFilePatch{}, err
		}
		newBytes, added, removed, err := applyHunksToBytes(fp.relPath, origBytes, fp.hunks, false)
		if err != nil {
			return stagedFilePatch{}, err
		}
		if len(newBytes) > MaxPatchFileBytes {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("patched file %q size %d bytes exceeds maximum %d bytes", fp.relPath, len(newBytes), MaxPatchFileBytes)
		}
		return stagedFilePatch{
			relPath:      fp.relPath,
			op:           patchOpModify,
			origBytes:    origBytes,
			origMode:     origMode,
			newBytes:     newBytes,
			hunks:        len(fp.hunks),
			linesAdded:   added,
			linesRemoved: removed,
		}, nil

	default:
		return stagedFilePatch{}, newPatchParseErrorf("unsupported patch operation %q for %q", fp.op, fp.relPath)
	}
}

func splitLines(data []byte) ([]string, bool) {
	if len(data) == 0 {
		return nil, false
	}
	s := string(data)
	trailingNewline := strings.HasSuffix(s, "\n")
	if trailingNewline {
		s = s[:len(s)-1]
	}
	return strings.Split(s, "\n"), trailingNewline
}

func joinLines(lines []string, trailingNewline bool) []byte {
	if len(lines) == 0 {
		return nil
	}
	out := strings.Join(lines, "\n")
	if trailingNewline {
		out += "\n"
	}
	return []byte(out)
}

func applyHunksToBytes(relPath string, orig []byte, hunks []diffHunk, isCreate bool) ([]byte, int, int, error) {
	origLines, origTrailingNL := splitLines(orig)
	out := make([]string, 0, len(origLines))
	origIdx := 0 // 0-based index into origLines
	totalAdded := 0
	totalRemoved := 0
	newTrailingNL := origTrailingNL
	if isCreate {
		newTrailingNL = true
	}

	fuzzyBudget := maxFuzzyLineComparisons
	for hi, h := range hunks {
		targetIdx, err := resolveHunkTargetIdx(relPath, hi, h, origLines, origIdx, &fuzzyBudget)
		if err != nil {
			return nil, 0, 0, err
		}

		// Copy unchanged lines before this hunk.
		out = append(out, origLines[origIdx:targetIdx]...)
		origIdx = targetIdx

		oldMatched := 0
		newEmitted := 0
		for _, dl := range h.lines {
			switch dl.kind {
			case diffContext:
				if origIdx >= len(origLines) {
					return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d context mismatch at line %d (reached EOF)", relPath, hi+1, origIdx+1)
				}
				if origLines[origIdx] != dl.text {
					return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d context mismatch at line %d: expected %q, found %q", relPath, hi+1, origIdx+1, dl.text, origLines[origIdx])
				}
				out = append(out, origLines[origIdx])
				origIdx++
				oldMatched++
				newEmitted++
			case diffDelete:
				if origIdx >= len(origLines) {
					return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d delete mismatch at line %d (reached EOF)", relPath, hi+1, origIdx+1)
				}
				if origLines[origIdx] != dl.text {
					return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d delete mismatch at line %d: expected %q, found %q", relPath, hi+1, origIdx+1, dl.text, origLines[origIdx])
				}
				origIdx++
				oldMatched++
				totalRemoved++
			case diffAdd:
				out = append(out, dl.text)
				newEmitted++
				totalAdded++
			}
		}

		if oldMatched != h.oldCount || newEmitted != h.newCount {
			return nil, 0, 0, newPatchParseErrorf("%s: hunk %d line count mismatch (header -%d +%d, body -%d +%d)", relPath, hi+1, h.oldCount, h.newCount, oldMatched, newEmitted)
		}
		// Validate old-side "\ No newline at end of file" marker when present.
		if !isCreate && h.oldNoNewlineEOF {
			if origIdx != len(origLines) || origTrailingNL {
				return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d expected no trailing newline at EOF", relPath, hi+1)
			}
		}

		// Track trailing newline state when hunk reaches the end of the original file or creates a new file.
		if isCreate || origIdx == len(origLines) {
			if h.newNoNewlineEOF {
				newTrailingNL = false
			} else if len(out) > 0 || newEmitted > 0 {
				//Why: When a zero-context deletion removes a no-trailing-newline final line,
				// newEmitted is 0, but any surviving earlier line in out still owned its trailing LF.
				newTrailingNL = true
			}
		}
	}

	// Copy remaining lines after the last hunk.
	if origIdx < len(origLines) {
		out = append(out, origLines[origIdx:]...)
		newTrailingNL = origTrailingNL
	}

	return joinLines(out, newTrailingNL), totalAdded, totalRemoved, nil
}

func extractOldSequence(lines []diffLine) ([]string, bool) {
	seq := make([]string, 0, len(lines))
	hasContext := false
	for _, dl := range lines {
		switch dl.kind {
		case diffContext:
			hasContext = true
			seq = append(seq, dl.text)
		case diffDelete:
			seq = append(seq, dl.text)
		}
	}
	return seq, hasContext
}

func matchLinesAt(origLines []string, start int, seq []string) bool {
	if start < 0 || start+len(seq) > len(origLines) {
		return false
	}
	for i, want := range seq {
		if origLines[start+i] != want {
			return false
		}
	}
	return true
}

// findHunkMatchesKMP locates up to maxMatches occurrences of oldSeq in origLines[origIdx:]
// using Knuth-Morris-Pratt in strict O(len(origLines)-origIdx + len(oldSeq)) time while
// deducting every comparison from *budget so adversarial periodic files cannot amplify CPU.
func findHunkMatchesKMP(origLines []string, origIdx int, oldSeq []string, maxMatches int, budget *int) ([]int, bool) {
	m := len(oldSeq)
	if m == 0 || origIdx+m > len(origLines) {
		return nil, false
	}
	lps := make([]int, m)
	for i, j := 1, 0; i < m; {
		*budget--
		if *budget < 0 {
			return nil, true
		}
		if oldSeq[i] == oldSeq[j] {
			j++
			lps[i] = j
			i++
		} else if j > 0 {
			j = lps[j-1]
		} else {
			i++
		}
	}
	var matches []int
	for i, j := origIdx, 0; i < len(origLines); {
		*budget--
		if *budget < 0 {
			return nil, true
		}
		if origLines[i] == oldSeq[j] {
			i++
			j++
			if j == m {
				matches = append(matches, i-m)
				if len(matches) >= maxMatches {
					return matches, false
				}
				j = lps[j-1]
			}
		} else if j > 0 {
			j = lps[j-1]
		} else {
			i++
		}
	}
	return matches, false
}

// resolveHunkTargetIdx tries the exact @@ oldStart position first, then falls back
// to searching the remaining unpatched portion of the file for a unique exact match
// of the hunk's old-line sequence (context + delete). Zero or >=2 matches fail closed.
// Hunks without any context lines never fuzzy-relocate and must match at exact oldStart.
func resolveHunkTargetIdx(relPath string, hi int, h diffHunk, origLines []string, origIdx int, fuzzyBudget *int) (int, error) {
	oldSeq, hasContext := extractOldSequence(h.lines)
	if len(oldSeq) == 0 {
		targetIdx := h.oldStart
		if targetIdx < origIdx {
			return 0, newPatchContextMismatchErrorf("%s: hunk %d overlaps previous hunk (expected line >= %d, got %d)", relPath, hi+1, origIdx+1, h.oldStart)
		}
		if targetIdx > len(origLines) {
			return 0, newPatchContextMismatchErrorf("%s: hunk %d starts at line %d beyond EOF (%d lines)", relPath, hi+1, h.oldStart, len(origLines))
		}
		return targetIdx, nil
	}

	exactIdx := h.oldStart - 1
	if exactIdx >= origIdx && matchLinesAt(origLines, exactIdx, oldSeq) {
		return exactIdx, nil
	}
	//Why: Require at least one context line before permitting fuzzy relocation so a
	// stale zero-context hunk (delete-only) cannot silently rewrite an unrelated
	// unique matching line elsewhere in the file.
	if !hasContext {
		if exactIdx < origIdx {
			return 0, newPatchContextMismatchErrorf("%s: hunk %d overlaps previous hunk (expected line >= %d, got %d)", relPath, hi+1, origIdx+1, h.oldStart)
		}
		if exactIdx > len(origLines) {
			return 0, newPatchContextMismatchErrorf("%s: hunk %d starts at line %d beyond EOF (%d lines)", relPath, hi+1, h.oldStart, len(origLines))
		}
		return 0, newPatchContextMismatchErrorf("%s: hunk %d has no context lines and does not match at line %d", relPath, hi+1, h.oldStart)
	}

	//Why: Use O(N+M) KMP with a hard per-file comparison budget so fuzzy relocation
	// cannot degrade to quadratic CPU on periodic files with long near-matching hunks.
	const maxAmbiguousMatches = 5
	matches, budgetExceeded := findHunkMatchesKMP(origLines, origIdx, oldSeq, maxAmbiguousMatches, fuzzyBudget)
	if budgetExceeded {
		return 0, newPatchContextMismatchErrorf("%s: hunk %d context mismatch at line %d and fuzzy relocation exceeded comparison budget", relPath, hi+1, h.oldStart)
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		lineNums := make([]string, len(matches))
		for i := range matches {
			lineNums[i] = strconv.Itoa(matches[i] + 1)
		}
		return 0, newPatchContextMismatchErrorf("%s: hunk %d context mismatch at line %d and fuzzy relocation is ambiguous (%d matching locations at lines %s)", relPath, hi+1, h.oldStart, len(matches), strings.Join(lineNums, ", "))
	}

	if exactIdx < origIdx {
		return 0, newPatchContextMismatchErrorf("%s: hunk %d overlaps previous hunk (expected line >= %d, got %d)", relPath, hi+1, origIdx+1, h.oldStart)
	}
	if exactIdx > len(origLines) {
		return 0, newPatchContextMismatchErrorf("%s: hunk %d starts at line %d beyond EOF (%d lines)", relPath, hi+1, h.oldStart, len(origLines))
	}
	return exactIdx, nil
}
