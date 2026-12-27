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
	// Normalize CRLF line endings in the diff wrapper only if needed; preserve line content cleanly.
	rawLines := strings.Split(patchText, "\n")
	if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
		rawLines = rawLines[:len(rawLines)-1]
	}

	var files []filePatch
	i := 0
	for i < len(rawLines) {
		line := rawLines[i]
		if strings.HasPrefix(line, "GIT binary patch") || (strings.HasPrefix(line, "Binary files ") && strings.HasSuffix(line, " differ")) {
			return nil, newPatchParseError("binary patches are not supported by apply_patch")
		}
		if strings.HasPrefix(line, "diff --git ") {
			i++
			for i < len(rawLines) && !strings.HasPrefix(rawLines[i], "--- ") && !strings.HasPrefix(rawLines[i], "diff --git ") {
				if strings.HasPrefix(rawLines[i], "GIT binary patch") || (strings.HasPrefix(rawLines[i], "Binary files ") && strings.HasSuffix(rawLines[i], " differ")) {
					return nil, newPatchParseError("binary patches are not supported by apply_patch")
				}
				if strings.HasPrefix(rawLines[i], "rename from ") || strings.HasPrefix(rawLines[i], "rename to ") {
					return nil, newPatchParseError("git rename patches are not supported; use delete + create hunks instead")
				}
				i++
			}
			if i >= len(rawLines) || strings.HasPrefix(rawLines[i], "diff --git ") {
				return nil, newPatchParseError("patch contains file header without ---/+++ lines")
			}
			continue
		}
		if !strings.HasPrefix(line, "--- ") {
			if strings.TrimSpace(line) == "" {
				i++
				continue
			}
			return nil, newPatchParseErrorf("unexpected line %d in unified diff: %q", i+1, line)
		}

		oldHeader := parseDiffHeaderPath(strings.TrimPrefix(line, "--- "))
		i++
		if i >= len(rawLines) || !strings.HasPrefix(rawLines[i], "+++ ") {
			return nil, newPatchParseErrorf("expected +++ header after --- %s", oldHeader)
		}
		newHeader := parseDiffHeaderPath(strings.TrimPrefix(rawLines[i], "+++ "))
		i++

		op, relPath, err := classifyPatchPaths(oldHeader, newHeader)
		if err != nil {
			return nil, err
		}

		fp := filePatch{
			oldPath: oldHeader,
			newPath: newHeader,
			op:      op,
			relPath: relPath,
		}

		for i < len(rawLines) {
			cur := rawLines[i]
			if strings.HasPrefix(cur, "diff --git ") || strings.HasPrefix(cur, "--- ") {
				break
			}
			if strings.HasPrefix(cur, "@@ ") {
				hunk, nextIdx, err := parseHunk(rawLines, i)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", relPath, err)
				}
				fp.hunks = append(fp.hunks, hunk)
				i = nextIdx
				continue
			}
			if strings.TrimSpace(cur) == "" {
				i++
				continue
			}
			return nil, newPatchParseErrorf("%s: unexpected line %d: %q", relPath, i+1, cur)
		}

		files = append(files, fp)
	}
	return files, nil
}

func parseDiffHeaderPath(raw string) string {
	// Strip optional tab-separated timestamp (e.g. "a/foo.go\t2026-01-01 ...")
	if idx := strings.IndexByte(raw, '\t'); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	// Strip surrounding quotes if present
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		if unq, err := strconv.Unquote(raw); err == nil {
			raw = unq
		}
	}
	return raw
}

func classifyPatchPaths(oldHeader, newHeader string) (patchOp, string, error) {
	isOldNull := oldHeader == "/dev/null"
	isNewNull := newHeader == "/dev/null"
	if isOldNull && isNewNull {
		return "", "", newPatchParseError("patch cannot have both --- /dev/null and +++ /dev/null")
	}

	stripPrefix := func(p, prefix string) string {
		if strings.HasPrefix(p, prefix) {
			return strings.TrimPrefix(p, prefix)
		}
		return p
	}

	if isOldNull {
		rel, err := sanitizePatchRelPath(stripPrefix(newHeader, "b/"))
		if err != nil {
			return "", "", err
		}
		return patchOpCreate, rel, nil
	}
	if isNewNull {
		rel, err := sanitizePatchRelPath(stripPrefix(oldHeader, "a/"))
		if err != nil {
			return "", "", err
		}
		return patchOpDelete, rel, nil
	}

	oldTrimmed := oldHeader
	newTrimmed := newHeader
	if strings.HasPrefix(oldTrimmed, "a/") && strings.HasPrefix(newTrimmed, "b/") {
		oldTrimmed = strings.TrimPrefix(oldTrimmed, "a/")
		newTrimmed = strings.TrimPrefix(newTrimmed, "b/")
	}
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

func parseHunk(lines []string, startIdx int) (diffHunk, int, error) {
	header := lines[startIdx]
	oldStart, oldCount, newStart, newCount, err := parseHunkHeader(header)
	if err != nil {
		return diffHunk{}, startIdx, err
	}
	h := diffHunk{
		oldStart: oldStart,
		oldCount: oldCount,
		newStart: newStart,
		newCount: newCount,
	}

	i := startIdx + 1
	oldSeen := 0
	newSeen := 0
	var lastKind diffLineKind

	for i < len(lines) {
		if oldSeen == oldCount && newSeen == newCount {
			// Consume optional "\ No newline at end of file" right after the last line.
			if strings.HasPrefix(lines[i], `\ `) {
				switch lastKind {
				case diffDelete:
					h.oldNoNewlineEOF = true
				case diffAdd:
					h.newNoNewlineEOF = true
				case diffContext:
					h.oldNoNewlineEOF = true
					h.newNoNewlineEOF = true
				}
				i++
				continue
			}
			break
		}

		line := lines[i]
		if strings.HasPrefix(line, `\ `) {
			switch lastKind {
			case diffDelete:
				h.oldNoNewlineEOF = true
			case diffAdd:
				h.newNoNewlineEOF = true
			case diffContext:
				h.oldNoNewlineEOF = true
				h.newNoNewlineEOF = true
			}
			i++
			continue
		}

		if line == "" {
			// Some diff generators emit an empty line for an empty context line.
			h.lines = append(h.lines, diffLine{kind: diffContext, text: ""})
			oldSeen++
			newSeen++
			lastKind = diffContext
			i++
			continue
		}

		switch line[0] {
		case ' ':
			h.lines = append(h.lines, diffLine{kind: diffContext, text: line[1:]})
			oldSeen++
			newSeen++
			lastKind = diffContext
		case '-':
			h.lines = append(h.lines, diffLine{kind: diffDelete, text: line[1:]})
			oldSeen++
			lastKind = diffDelete
		case '+':
			h.lines = append(h.lines, diffLine{kind: diffAdd, text: line[1:]})
			newSeen++
			lastKind = diffAdd
		default:
			return diffHunk{}, i, newPatchParseErrorf("invalid hunk line %d: %q", i+1, line)
		}
		i++
	}

	if oldSeen != oldCount || newSeen != newCount {
		return diffHunk{}, i, newPatchParseErrorf("truncated hunk starting at line %d (expected -%d +%d, got -%d +%d)", startIdx+1, oldCount, newCount, oldSeen, newSeen)
	}
	return h, i, nil
}

func parseHunkHeader(header string) (int, int, int, int, error) {
	// Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@[ optional heading]
	if !strings.HasPrefix(header, "@@ ") {
		return 0, 0, 0, 0, newPatchParseErrorf("invalid hunk header %q", header)
	}
	rest := strings.TrimPrefix(header, "@@ ")
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, 0, 0, newPatchParseErrorf("unterminated hunk header %q", header)
	}
	spec := strings.TrimSpace(rest[:endIdx])
	parts := strings.Fields(spec)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "-") || !strings.HasPrefix(parts[1], "+") {
		return 0, 0, 0, 0, newPatchParseErrorf("malformed hunk range %q", header)
	}
	oldStart, oldCount, err := parseHunkRange(parts[0][1:])
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("invalid old range in %q: %w", header, err)
	}
	newStart, newCount, err := parseHunkRange(parts[1][1:])
	if err != nil {
		return 0, 0, 0, 0, fmt.Errorf("invalid new range in %q: %w", header, err)
	}
	return oldStart, oldCount, newStart, newCount, nil
}

func parseHunkRange(r string) (int, int, error) {
	if idx := strings.IndexByte(r, ','); idx >= 0 {
		start, err := strconv.Atoi(r[:idx])
		if err != nil || start < 0 {
			return 0, 0, newPatchParseErrorf("invalid start %q", r[:idx])
		}
		count, err := strconv.Atoi(r[idx+1:])
		if err != nil || count < 0 {
			return 0, 0, newPatchParseErrorf("invalid count %q", r[idx+1:])
		}
		return start, count, nil
	}
	start, err := strconv.Atoi(r)
	if err != nil || start < 0 {
		return 0, 0, newPatchParseErrorf("invalid start %q", r)
	}
	return start, 1, nil
}
