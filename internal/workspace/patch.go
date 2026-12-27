package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// MaxPatchBytes is the maximum allowed raw unified diff size (2 MiB).
	MaxPatchBytes = 2 * 1024 * 1024
	// MaxPatchFiles is the maximum number of files that may be modified in a single patch.
	MaxPatchFiles = 50
	// MaxPatchFileBytes is the maximum allowed size (before or after patching) of any single file (5 MiB).
	MaxPatchFileBytes = 5 * 1024 * 1024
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
	oldPath string
	newPath string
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

// ApplyPatch parses a standard Unified Diff, validates all hunks and security boundaries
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
	staged := make([]stagedFilePatch, 0, len(parsed))
	for _, fp := range parsed {
		//Why: Fold case after slash normalization so case-insensitive filesystems (macOS/Windows)
		// cannot stage colliding targets such as Foo.go and foo.go in the same patch.
		canonKey := strings.ToLower(path.Clean(filepath.ToSlash(fp.relPath)))
		if _, dup := seenPaths[canonKey]; dup {
			return nil, newPatchParseErrorf("patch targets %q more than once", fp.relPath)
		}
		seenPaths[canonKey] = struct{}{}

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
		Alias:        security.WorkspaceAlias(proj),
		DryRun:       dryRun,
		Files:        summaries,
		TotalAdded:   totalAdded,
		TotalRemoved: totalRemoved,
	}, nil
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
		} else {
			origLines, _ := splitLines(origBytes)
			removed = len(origLines)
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

	for hi, h := range hunks {
		var targetIdx int
		if h.oldCount == 0 {
			targetIdx = h.oldStart
		} else {
			targetIdx = h.oldStart - 1
		}
		if targetIdx < origIdx {
			return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d overlaps previous hunk (expected line >= %d, got %d)", relPath, hi+1, origIdx+1, h.oldStart)
		}
		if targetIdx > len(origLines) {
			return nil, 0, 0, newPatchContextMismatchErrorf("%s: hunk %d starts at line %d beyond EOF (%d lines)", relPath, hi+1, h.oldStart, len(origLines))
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

		// Track trailing newline state when hunk reaches the end of the original file or creates a new file.
		if isCreate || origIdx == len(origLines) {
			if h.newNoNewlineEOF {
				newTrailingNL = false
			} else if newEmitted > 0 {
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

func parseUnifiedDiff(patchText string) ([]filePatch, error) {
	//Why: Delegate unified/git diff parsing to github.com/bluekeyes/go-gitdiff/gitdiff
	// instead of maintaining a hand-rolled header/hunk/quoting parser.
	parsedFiles, preamble, err := gitdiff.Parse(strings.NewReader(patchText))
	if err != nil {
		return nil, newPatchParseErrorf("parse unified diff: %v", err)
	}
	if trimmed := strings.TrimSpace(preamble); trimmed != "" {
		return nil, newPatchParseErrorf("unexpected content before diff header: %q", trimmed)
	}

	//Why: go-gitdiff strips git's a/ and b/ prefixes automatically when a "diff --git"
	// header is present, but preserves raw ---/+++ paths for traditional unified diffs
	// that omit "diff --git". Only strip a/ or b/ prefixes in the non-git-header case
	// so real directories named "a/" or "b/" in git diffs are not double-stripped.
	hasGitHeader := strings.HasPrefix(patchText, "diff --git ") || strings.Contains(patchText, "\ndiff --git ")

	files := make([]filePatch, 0, len(parsedFiles))
	for _, f := range parsedFiles {
		if f.IsBinary {
			return nil, newPatchParseError("binary patches are not supported by apply_patch")
		}
		if f.IsRename || f.IsCopy {
			return nil, newPatchParseError("git rename patches are not supported; use delete + create hunks instead")
		}

		op, relPath, err := classifyGitDiffFile(f, hasGitHeader)
		if err != nil {
			return nil, err
		}

		fp := filePatch{
			oldPath: f.OldName,
			newPath: f.NewName,
			op:      op,
			relPath: relPath,
			hunks:   make([]diffHunk, 0, len(f.TextFragments)),
		}
		for _, frag := range f.TextFragments {
			if err := frag.Validate(); err != nil {
				return nil, newPatchParseErrorf("%s: %v", relPath, err)
			}
			h := diffHunk{
				oldStart: int(frag.OldPosition),
				oldCount: int(frag.OldLines),
				newStart: int(frag.NewPosition),
				newCount: int(frag.NewLines),
				lines:    make([]diffLine, 0, len(frag.Lines)),
			}
			for _, l := range frag.Lines {
				text := strings.TrimSuffix(l.Line, "\n")
				switch l.Op {
				case gitdiff.OpContext:
					h.lines = append(h.lines, diffLine{kind: diffContext, text: text})
					if l.NoEOL() {
						h.oldNoNewlineEOF = true
						h.newNoNewlineEOF = true
					}
				case gitdiff.OpDelete:
					h.lines = append(h.lines, diffLine{kind: diffDelete, text: text})
					if l.NoEOL() {
						h.oldNoNewlineEOF = true
					}
				case gitdiff.OpAdd:
					h.lines = append(h.lines, diffLine{kind: diffAdd, text: text})
					if l.NoEOL() {
						h.newNoNewlineEOF = true
					}
				}
			}
			fp.hunks = append(fp.hunks, h)
		}

		files = append(files, fp)
	}
	return files, nil
}

func classifyGitDiffFile(f *gitdiff.File, hasGitHeader bool) (patchOp, string, error) {
	isOldNull := f.IsNew || f.OldName == "" || f.OldName == "/dev/null"
	isNewNull := f.IsDelete || f.NewName == "" || f.NewName == "/dev/null"
	if isOldNull && isNewNull {
		return "", "", newPatchParseError("patch cannot have both --- /dev/null and +++ /dev/null")
	}

	stripPrefix := func(p, prefix string) string {
		if !hasGitHeader && strings.HasPrefix(p, prefix) {
			return strings.TrimPrefix(p, prefix)
		}
		return p
	}

	if isOldNull {
		rel, err := sanitizePatchRelPath(stripPrefix(f.NewName, "b/"))
		if err != nil {
			return "", "", err
		}
		return patchOpCreate, rel, nil
	}
	if isNewNull {
		rel, err := sanitizePatchRelPath(stripPrefix(f.OldName, "a/"))
		if err != nil {
			return "", "", err
		}
		return patchOpDelete, rel, nil
	}

	oldTrimmed := f.OldName
	if !hasGitHeader {
		if strings.HasPrefix(oldTrimmed, "a/") {
			oldTrimmed = strings.TrimPrefix(oldTrimmed, "a/")
		} else if strings.HasPrefix(oldTrimmed, "b/") {
			oldTrimmed = strings.TrimPrefix(oldTrimmed, "b/")
		}
	}
	newTrimmed := stripPrefix(f.NewName, "b/")
	oldRel, err := sanitizePatchRelPath(oldTrimmed)
	if err != nil {
		return "", "", err
	}
	newRel, err := sanitizePatchRelPath(newTrimmed)
	if err != nil {
		return "", "", err
	}
	if oldRel != newRel {
		return "", "", newPatchParseErrorf("mismatched paths in modify header (%q vs %q); use delete + create for renames", oldRel, newRel)
	}
	return patchOpModify, newRel, nil
}

func sanitizePatchRelPath(raw string) (string, error) {
	//Why: Delegate patch target path validation to security.ParseSafeRelSegments
	// so apply_patch enforces the exact same .git alias (.git./.git ), control-char,
	// Windows ADS, and Unix-backslash invariants as SafeRoot/safefs.
	segs, err := security.ParseSafeRelSegments(raw, true)
	if err != nil {
		return "", newPatchPolicyError(fmt.Sprintf("patch target path %q rejected: %v", raw, err), err)
	}
	return strings.Join(segs, "/"), nil
}
