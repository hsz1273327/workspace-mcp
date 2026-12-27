package workspace

import (
	"strconv"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// parseUnifiedDiff splits patchText into per-file sections and delegates diff/hunk
// parsing and validation to github.com/bluekeyes/go-gitdiff/gitdiff.
func parseUnifiedDiff(patchText string) ([]filePatch, error) {
	sections, err := splitUnifiedDiffSections(patchText)
	if err != nil {
		return nil, err
	}
	if len(sections) == 0 {
		return nil, newPatchParseError("patch contains no file operations")
	}

	files := make([]filePatch, 0, len(sections))
	for _, sec := range sections {
		fp, err := parseDiffSection(sec)
		if err != nil {
			return nil, err
		}
		files = append(files, fp)
	}
	return files, nil
}

type diffSection struct {
	hasGitHeader bool
	rawOld       string
	rawNew       string
	hasHunk      bool
	text         string
}

func parseDiffSection(sec diffSection) (filePatch, error) {
	// Traditional zero-hunk create/delete (e.g. "--- /dev/null\n+++ b/empty.txt\n"):
	// go-gitdiff ignores header-only traditional diffs without hunks, so handle them directly.
	if !sec.hasGitHeader && !sec.hasHunk {
		op, relPath, err := classifyTraditionalPaths(sec.rawOld, sec.rawNew)
		if err != nil {
			return filePatch{}, err
		}
		if op == patchOpModify {
			return filePatch{}, newPatchParseErrorf("patch for %q has no hunks", relPath)
		}
		return filePatch{op: op, relPath: relPath}, nil
	}

	parsedFiles, _, err := gitdiff.Parse(strings.NewReader(sec.text))
	if err != nil {
		return filePatch{}, newPatchParseErrorf("invalid unified diff: %v", err)
	}
	if len(parsedFiles) != 1 {
		return filePatch{}, newPatchParseErrorf("diff section produced %d files (expected 1)", len(parsedFiles))
	}
	f := parsedFiles[0]
	if f.IsBinary {
		return filePatch{}, newPatchParseError("binary patches are not supported")
	}
	if f.IsRename || f.IsCopy {
		return filePatch{}, newPatchParseError("file rename/copy patches are not supported; use delete + create")
	}

	op, relPath, err := classifyGitDiffFile(f, sec)
	if err != nil {
		return filePatch{}, err
	}

	hunks, err := convertGitDiffFragments(f, relPath, op)
	if err != nil {
		return filePatch{}, err
	}
	return filePatch{op: op, relPath: relPath, hunks: hunks}, nil
}

func convertGitDiffFragments(f *gitdiff.File, relPath string, op patchOp) ([]diffHunk, error) {
	hunks := make([]diffHunk, 0, len(f.TextFragments))
	for _, frag := range f.TextFragments {
		if err := frag.Validate(); err != nil {
			return nil, newPatchParseErrorf("invalid diff hunk for %q: %v", relPath, err)
		}
		if frag.OldPosition < 0 || frag.OldLines < 0 || frag.NewPosition < 0 || frag.NewLines < 0 {
			return nil, newPatchParseErrorf("negative hunk coordinates for %q", relPath)
		}
		lines := make([]diffLine, 0, len(frag.Lines))
		var oldNoEOF, newNoEOF bool
		for _, l := range frag.Lines {
			var kind diffLineKind
			switch l.Op {
			case gitdiff.OpContext:
				kind = diffContext
				if l.NoEOL() {
					oldNoEOF = true
					newNoEOF = true
				}
			case gitdiff.OpAdd:
				kind = diffAdd
				if l.NoEOL() {
					newNoEOF = true
				}
			case gitdiff.OpDelete:
				kind = diffDelete
				if l.NoEOL() {
					oldNoEOF = true
				}
			default:
				return nil, newPatchParseErrorf("unsupported diff line op %q in %q", l.Op, relPath)
			}
			text := strings.TrimSuffix(strings.TrimSuffix(l.Line, "\n"), "\r")
			lines = append(lines, diffLine{
				kind: kind,
				text: text,
			})
		}
		hunks = append(hunks, diffHunk{
			oldStart:        int(frag.OldPosition),
			oldCount:        int(frag.OldLines),
			newStart:        int(frag.NewPosition),
			newCount:        int(frag.NewLines),
			lines:           lines,
			oldNoNewlineEOF: oldNoEOF,
			newNoNewlineEOF: newNoEOF,
		})
	}
	if len(hunks) == 0 && op == patchOpModify {
		return nil, newPatchParseErrorf("patch for %q has no hunks", relPath)
	}
	return hunks, nil
}

// splitUnifiedDiffSections partitions a unified diff into single-file sections while
// consuming exact hunk line counts so hunk body lines resembling "--- "/"+++ " never
// start a spurious file section.
func splitUnifiedDiffSections(patchText string) ([]diffSection, error) {
	rawLines := strings.Split(patchText, "\n")
	var sections []diffSection
	var cur *diffSection
	var buf []string
	// gitHeaderPhase tracks whether cur (a "diff --git" section) can still accept
	// its own "--- "/"+++ " header lines before entering hunks or ending.
	gitHeaderPhase := false
	gitSawNewMode := false
	gitSawDelMode := false
	gitSawModeOnly := false
	oldRem, newRem := 0, 0

	flush := func() {
		if cur == nil {
			return
		}
		cur.text = strings.Join(buf, "\n") + "\n"
		sections = append(sections, *cur)
		cur = nil
		buf = nil
		gitHeaderPhase = false
		gitSawNewMode = false
		gitSawDelMode = false
		gitSawModeOnly = false
	}

	for i := 0; i < len(rawLines); i++ {
		line := strings.TrimSuffix(rawLines[i], "\r")
		if oldRem > 0 || newRem > 0 {
			buf = append(buf, line)
			oldRem, newRem = consumeHunkBodyLine(line, oldRem, newRem)
			continue
		}

		if strings.HasPrefix(line, "diff --git ") {
			flush()
			cur = &diffSection{hasGitHeader: true}
			buf = append(buf, line)
			gitHeaderPhase = true
			continue
		}

		if oc, nc, ok := parseHunkHeaderCounts(line); ok {
			if cur == nil {
				return nil, newPatchParseError("hunk header found before file header")
			}
			cur.hasHunk = true
			gitHeaderPhase = false
			buf = append(buf, line)
			oldRem, newRem = oc, nc
			continue
		}

		if strings.HasPrefix(line, "--- ") && i+1 < len(rawLines) &&
			strings.HasPrefix(strings.TrimSuffix(rawLines[i+1], "\r"), "+++ ") {
			nextLine := strings.TrimSuffix(rawLines[i+1], "\r")
			rawOld, err := parseTraditionalHeaderPath(line[4:])
			if err != nil {
				return nil, err
			}
			rawNew, err := parseTraditionalHeaderPath(nextLine[4:])
			if err != nil {
				return nil, err
			}

			belongsToCurGit := false
			if cur != nil && cur.hasGitHeader && gitHeaderPhase {
				//Why: An empty new/deleted or mode-only "diff --git" entry has no "---"/"+++"
				// lines; verify the pair is compatible with the active git header before
				// attaching it so a following traditional file starts a fresh section.
				belongsToCurGit = isGitSectionHeaderPairCompatible(buf[0], rawOld, rawNew, gitSawNewMode, gitSawDelMode, gitSawModeOnly)
			}

			if belongsToCurGit {
				buf = append(buf, line, nextLine)
				gitHeaderPhase = false
				i++
				continue
			}

			flush()
			cur = &diffSection{rawOld: rawOld, rawNew: rawNew}
			buf = append(buf, line, nextLine)
			i++
			continue
		}

		if cur != nil {
			if gitHeaderPhase {
				switch {
				case strings.HasPrefix(line, "new file mode "):
					gitSawNewMode = true
				case strings.HasPrefix(line, "deleted file mode "):
					gitSawDelMode = true
				case strings.HasPrefix(line, "old mode "), strings.HasPrefix(line, "new mode "):
					gitSawModeOnly = true
				case line == "" || strings.HasPrefix(line, "Binary files ") || strings.HasPrefix(line, "GIT binary patch"):
					gitHeaderPhase = false
				}
			}
			buf = append(buf, line)
		}
	}
	flush()
	return sections, nil
}

func isGitSectionHeaderPairCompatible(diffGitLine, rawOld, rawNew string, sawNewMode, sawDelMode, sawModeOnly bool) bool {
	if sawNewMode && rawOld != "/dev/null" {
		return false
	}
	if sawDelMode && rawNew != "/dev/null" {
		return false
	}
	if sawModeOnly && !sawNewMode && !sawDelMode {
		// Compare against the target path parsed from the "diff --git" line so a
		// mode-only git entry followed by a different traditional file is never merged.
		if f, ok := parseDiffGitLineTarget(diffGitLine); ok {
			oldNorm := strings.TrimPrefix(rawOld, "a/")
			newNorm := strings.TrimPrefix(rawNew, "b/")
			if oldNorm != f && newNorm != f {
				return false
			}
		}
	}
	if sawNewMode && rawOld == "/dev/null" {
		if f, ok := parseDiffGitLineTarget(diffGitLine); ok {
			if strings.TrimPrefix(rawNew, "b/") != f {
				return false
			}
		}
	}
	if sawDelMode && rawNew == "/dev/null" {
		if f, ok := parseDiffGitLineTarget(diffGitLine); ok {
			if strings.TrimPrefix(rawOld, "a/") != f {
				return false
			}
		}
	}
	return true
}

func parseDiffGitLineTarget(diffGitLine string) (string, bool) {
	files, _, err := gitdiff.Parse(strings.NewReader(diffGitLine + "\nnew file mode 100644\n"))
	if err != nil || len(files) != 1 {
		return "", false
	}
	if files[0].NewName != "" {
		return files[0].NewName, true
	}
	if files[0].OldName != "" {
		return files[0].OldName, true
	}
	return "", false
}

func parseHunkHeaderCounts(line string) (int, int, bool) {
	if !strings.HasPrefix(line, "@@ -") {
		return 0, 0, false
	}
	endIdx := strings.Index(line[4:], " @@")
	if endIdx < 0 {
		return 0, 0, false
	}
	spec := strings.TrimSpace(line[4 : 4+endIdx])
	parts := strings.Fields(spec)
	if len(parts) != 2 || !strings.HasPrefix(parts[1], "+") {
		return 0, 0, false
	}
	oc, ok1 := parseHunkRangeCount(parts[0])
	nc, ok2 := parseHunkRangeCount(parts[1][1:])
	if !ok1 || !ok2 {
		return 0, 0, false
	}
	return oc, nc, true
}

func parseHunkRangeCount(rangeSpec string) (int, bool) {
	_, countStr, hasComma := strings.Cut(rangeSpec, ",")
	if !hasComma {
		n, err := strconv.Atoi(rangeSpec)
		if err != nil || n < 0 {
			return 0, false
		}
		return 1, true
	}
	c, err := strconv.Atoi(countStr)
	if err != nil || c < 0 {
		return 0, false
	}
	return c, true
}

// parseTraditionalHeaderPath extracts the file path from a "--- "/"+++ " header value,
// supporting C-quoted paths (e.g. `"a/dir with space/note.txt"`) and trailing timestamps.
func parseTraditionalHeaderPath(rest string) (string, error) {
	if idx := strings.IndexByte(rest, '\t'); idx >= 0 {
		rest = rest[:idx]
	}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, `"`) {
		unquoted, err := strconv.Unquote(rest)
		if err != nil {
			return "", newPatchParseErrorf("invalid quoted patch path %q: %v", rest, err)
		}
		return unquoted, nil
	}
	return rest, nil
}

func classifyGitDiffFile(f *gitdiff.File, sec diffSection) (patchOp, string, error) {
	if !sec.hasGitHeader {
		return classifyTraditionalPaths(sec.rawOld, sec.rawNew)
	}
	oldName := f.OldName
	newName := f.NewName
	isOldNull := f.IsNew || oldName == "" || oldName == "/dev/null"
	isNewNull := f.IsDelete || newName == "" || newName == "/dev/null"

	if isOldNull && isNewNull {
		return "", "", newPatchParseError("patch cannot have both --- /dev/null and +++ /dev/null")
	}
	if isOldNull {
		rel, err := sanitizePatchRelPath(newName)
		if err != nil {
			return "", "", err
		}
		return patchOpCreate, rel, nil
	}
	if isNewNull {
		rel, err := sanitizePatchRelPath(oldName)
		if err != nil {
			return "", "", err
		}
		return patchOpDelete, rel, nil
	}
	relOld, err := sanitizePatchRelPath(oldName)
	if err != nil {
		return "", "", err
	}
	relNew, err := sanitizePatchRelPath(newName)
	if err != nil {
		return "", "", err
	}
	if relOld != relNew {
		return "", "", newPatchParseErrorf("mismatched paths in patch (%q -> %q); renames are not supported", relOld, relNew)
	}
	return patchOpModify, relNew, nil
}

// classifyTraditionalPaths applies a single consistent prefix policy for traditional
// unified diffs (no "diff --git" header):
//   - Create ("--- /dev/null" / "+++ path"): strip canonical "b/" prefix.
//   - Delete ("--- path" / "+++ /dev/null"): strip canonical "a/" prefix.
//   - Modify ("--- old" / "+++ new"): strip canonical "a/" + "b/" when paired on the
//     same target; otherwise preserve literal paths when old == new (supporting real
//     a/ or b/ directories).
func classifyTraditionalPaths(oldName, newName string) (patchOp, string, error) {
	isOldNull := oldName == "" || oldName == "/dev/null"
	isNewNull := newName == "" || newName == "/dev/null"

	if isOldNull && isNewNull {
		return "", "", newPatchParseError("patch cannot have both --- /dev/null and +++ /dev/null")
	}
	if isOldNull {
		rel, err := sanitizePatchRelPath(strings.TrimPrefix(newName, "b/"))
		if err != nil {
			return "", "", err
		}
		return patchOpCreate, rel, nil
	}
	if isNewNull {
		rel, err := sanitizePatchRelPath(strings.TrimPrefix(oldName, "a/"))
		if err != nil {
			return "", "", err
		}
		return patchOpDelete, rel, nil
	}
	if strings.HasPrefix(oldName, "a/") && strings.HasPrefix(newName, "b/") &&
		strings.TrimPrefix(oldName, "a/") == strings.TrimPrefix(newName, "b/") {
		oldName = strings.TrimPrefix(oldName, "a/")
		newName = strings.TrimPrefix(newName, "b/")
	}
	relOld, err := sanitizePatchRelPath(oldName)
	if err != nil {
		return "", "", err
	}
	relNew, err := sanitizePatchRelPath(newName)
	if err != nil {
		return "", "", err
	}
	if relOld != relNew {
		return "", "", newPatchParseErrorf("mismatched paths in patch (%q -> %q); renames are not supported", relOld, relNew)
	}
	return patchOpModify, relNew, nil
}

func sanitizePatchRelPath(raw string) (string, error) {
	if raw == "" {
		return "", newPatchParseError("empty patch target path")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
		return "", newPatchPolicyErrorf("absolute path %q is forbidden in patch", raw)
	}
	segs, err := security.ParseSafeRelSegments(raw, true)
	if err != nil {
		return "", newPatchPolicyErrorf("unsafe patch path %q: %v", raw, err)
	}
	if len(segs) == 0 {
		return "", newPatchParseError("empty patch target path")
	}
	return strings.Join(segs, "/"), nil
}

func consumeHunkBodyLine(line string, oldRem, newRem int) (int, int) {
	switch {
	case strings.HasPrefix(line, `\ `):
		return oldRem, newRem
	case strings.HasPrefix(line, "-"):
		if oldRem > 0 {
			oldRem--
		}
	case strings.HasPrefix(line, "+"):
		if newRem > 0 {
			newRem--
		}
	default:
		if oldRem > 0 {
			oldRem--
		}
		if newRem > 0 {
			newRem--
		}
	}
	return oldRem, newRem
}
