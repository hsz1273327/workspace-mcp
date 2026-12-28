package workspace

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// parseUnifiedDiff delegates Unified Diff parsing directly to
// github.com/bluekeyes/go-gitdiff/gitdiff with zero custom pre-splitting or prefix-stripping
// heuristics. Supported diff syntax matches go-gitdiff natively (Git "diff --git" strips a/
// and b/ prefixes natively; traditional "diff -u" uses literal repo-relative paths), while
// non-empty preambles, binary patches, renames/copies, and unsafe paths fail closed.
func parseUnifiedDiff(patchText string) ([]filePatch, error) {
	//Why: Try strict go-gitdiff parsing first so valid unified diffs (including hunks ending
	// with "--- "/"+++ " body lines before another hunk or EOF) are never altered by count
	// normalization; only fall back to normalizing miscounted @@ headers on parse failure.
	parsedFiles, preamble, err := gitdiff.Parse(strings.NewReader(patchText))
	if err != nil {
		if normalized := normalizeHunkHeaderCounts(patchText); normalized != patchText {
			if normFiles, normPreamble, normErr := gitdiff.Parse(strings.NewReader(normalized)); normErr == nil {
				parsedFiles, preamble, err = normFiles, normPreamble, nil
			}
		}
	}
	if err != nil {
		return nil, newPatchParseErrorf("invalid unified diff: %v", err)
	}
	if strings.TrimSpace(preamble) != "" {
		return nil, newPatchParseError("unexpected content before first diff header")
	}
	if len(parsedFiles) == 0 {
		return nil, newPatchParseError("patch contains no file operations")
	}

	files := make([]filePatch, 0, len(parsedFiles))
	totalHunks := 0
	for _, f := range parsedFiles {
		if f.IsBinary {
			return nil, newPatchParseError("binary patches are not supported")
		}
		if f.IsRename || f.IsCopy {
			return nil, newPatchParseError("file rename/copy patches are not supported; use delete + create")
		}
		op, relPath, err := classifyGitDiffFile(f)
		if err != nil {
			return nil, err
		}
		if len(f.TextFragments) > MaxPatchHunksPerFile {
			return nil, newPatchInvalidInputErrorf("patch for %q contains %d hunks, exceeding maximum of %d hunks per file", relPath, len(f.TextFragments), MaxPatchHunksPerFile)
		}
		totalHunks += len(f.TextFragments)
		if totalHunks > MaxPatchTotalHunks {
			return nil, newPatchInvalidInputErrorf("patch contains more than maximum %d total hunks", MaxPatchTotalHunks)
		}
		hunks, err := convertGitDiffFragments(f, relPath, op)
		if err != nil {
			return nil, err
		}
		files = append(files, filePatch{
			op:      op,
			relPath: relPath,
			hunks:   hunks,
		})
	}
	return files, nil
}

func classifyGitDiffFile(f *gitdiff.File) (patchOp, string, error) {
	oldName := f.OldName
	newName := f.NewName
	//Why: Only explicit git new/delete flags or the exact "/dev/null" sentinel signify creation/deletion; empty paths must fail closed.
	isOldNull := f.IsNew || oldName == "/dev/null"
	isNewNull := f.IsDelete || newName == "/dev/null"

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
			//Why: Strip only the LF line terminator so CRLF file content preserves its trailing CR.
			text := strings.TrimSuffix(l.Line, "\n")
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

var hunkHeaderRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$`)

func isGitExtendedHeaderLine(line string) bool {
	for _, prefix := range []string{
		"index ", "old mode ", "new mode ", "deleted file mode ", "new file mode ",
		"copy from ", "copy to ", "rename from ", "rename to ",
		"similarity index ", "dissimilarity index ", "Binary files ",
	} {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

func isDiffStructuralBoundary(lines []string, idx int) bool {
	if idx >= len(lines) {
		return true
	}
	line := strings.TrimSuffix(lines[idx], "\r")
	return strings.HasPrefix(line, "@@ ") || strings.HasPrefix(line, "diff --git ")
}

// isAmbiguousPlainDiffHeader reports whether lines[idx:idx+2] is a "--- "/"+++ " pair
// inside a plain "diff -u" hunk body (without "diff --git " delimiters).
//
// Why: In plain "diff -u" patches without "diff --git " markers, any "--- "/"+++ " pair
// inside a hunk body is lexically indistinguishable from deleting "-- ..." / adding "++ ..."
// vs. starting a new file section (even when followed by "@@ "), so normalization aborts
// fail-closed and lets strict go-gitdiff reject miscounted ambiguous patches.
func isAmbiguousPlainDiffHeader(lines []string, idx int, inGitDiff bool) bool {
	if inGitDiff || idx+1 >= len(lines) {
		return false
	}
	return strings.HasPrefix(strings.TrimSuffix(lines[idx], "\r"), "--- ") &&
		strings.HasPrefix(strings.TrimSuffix(lines[idx+1], "\r"), "+++ ")
}

// normalizeHunkHeaderCounts recalculates old/new line counts in @@ hunk headers
// from the actual hunk body up to the next structural boundary (next @@, diff --git,
// next ---/+++ file header, or EOF) before delegating to go-gitdiff.
//
// Why: LLMs frequently miscount hunk lengths by +/-1 line on longer patches,
// causing go-gitdiff to reject otherwise valid diffs with truncated-hunk errors.
// Malformed non-diff lines stop scanning immediately so go-gitdiff still fails closed.
func normalizeHunkHeaderCounts(patchText string) string {
	lines := strings.Split(patchText, "\n")
	endsWithNL := strings.HasSuffix(patchText, "\n")
	changed := false
	inGitDiff := false
	sawGitHeader := false
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		cr := ""
		if strings.HasSuffix(raw, "\r") {
			cr = "\r"
			raw = raw[:len(raw)-1]
		}
		if strings.HasPrefix(raw, "diff --git ") {
			inGitDiff = true
			sawGitHeader = true
			continue
		}
		//Why: Scope inGitDiff per file section so a plain "diff -u" section following
		// a "diff --git " section re-enables the "--- "/"+++ " ambiguity guard.
		if strings.HasPrefix(raw, "--- ") && i+1 < len(lines) &&
			strings.HasPrefix(strings.TrimSuffix(lines[i+1], "\r"), "+++ ") {
			inGitDiff = sawGitHeader
			sawGitHeader = false
			i++
			continue
		}
		if sawGitHeader && !isGitExtendedHeaderLine(raw) {
			sawGitHeader = false
		}
		m := hunkHeaderRe.FindStringSubmatch(raw)
		if m == nil {
			continue
		}
		oldCount := 0
		newCount := 0
		j := i + 1
		for ; j < len(lines); j++ {
			bodyLine := strings.TrimSuffix(lines[j], "\r")
			//Why: In plain "diff -u" patches (no "diff --git " markers), a "--- "/"+++ " pair
			// without a following "@@ " hunk header is ambiguous between a truncated/header-only
			// next file section and body lines, so abort normalization and let strict parsing fail closed.
			if isAmbiguousPlainDiffHeader(lines, j, inGitDiff) {
				return patchText
			}
			if isDiffStructuralBoundary(lines, j) {
				break
			}
			if bodyLine == "" {
				//Why: go-gitdiff treats bare empty lines inside a hunk as empty context lines,
				k := j + 1
				for k < len(lines) && strings.TrimSuffix(lines[k], "\r") == "" {
					k++
				}
				if isAmbiguousPlainDiffHeader(lines, k, inGitDiff) {
					return patchText
				}
				if k == len(lines) {
					//Why: Exclude only the single synthetic trailing empty element produced by
					// strings.Split when patchText ends in "\n"; any preceding empty lines are
					// bare-empty context lines in go-gitdiff.
					count := k - j
					if endsWithNL && count > 0 {
						count--
					}
					oldCount += count
					newCount += count
					j = k
					break
				}
				if isDiffStructuralBoundary(lines, k) {
					oldCount += k - j
					newCount += k - j
					j = k
					break
				}
				//Why: Advance across the entire contiguous run of bare empty lines in one step
				// so long runs of "\n" stay O(n) rather than rescanning O(R^2).
				oldCount += k - j
				newCount += k - j
				j = k - 1
				continue
			}
			switch bodyLine[0] {
			case ' ':
				oldCount++
				newCount++
			case '-':
				oldCount++
			case '+':
				newCount++
			case '\\':
				// "\ No newline at end of file" marker does not contribute to line counts.
			default:
				// Stop scanning on unexpected non-diff lines so go-gitdiff rejects them fail-closed.
				goto doneScan
			}
		}
	doneScan:
		if oldCount > 0 || newCount > 0 {
			rebuilt := fmt.Sprintf("@@ -%s,%d +%s,%d @@%s%s", m[1], oldCount, m[3], newCount, m[5], cr)
			if rebuilt != lines[i] {
				lines[i] = rebuilt
				changed = true
			}
		}
		i = j - 1
	}
	if !changed {
		return patchText
	}
	return strings.Join(lines, "\n")
}
