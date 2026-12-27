package workspace

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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

	//Why: go-gitdiff collapses traditional ---/+++ modify headers into a single name and
	// omits per-file git-header provenance, so extract per-file header metadata to handle
	// mixed git/traditional patches and real a/ or b/ paths accurately.
	headers, err := extractDiffFileHeaderMeta(patchText, parsedFiles)
	if err != nil {
		return nil, err
	}
	if len(headers) != len(parsedFiles) {
		return nil, newPatchParseErrorf("diff file header count mismatch (parsed %d files, found %d headers)", len(parsedFiles), len(headers))
	}

	files := make([]filePatch, 0, len(parsedFiles))
	for i, f := range parsedFiles {
		if f.IsBinary {
			return nil, newPatchParseError("binary patches are not supported by apply_patch")
		}
		if f.IsRename || f.IsCopy {
			return nil, newPatchParseError("git rename patches are not supported; use delete + create hunks instead")
		}

		op, relPath, err := classifyGitDiffFile(f, headers[i])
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

type diffFileHeaderMeta struct {
	hasGitHeader bool
	rawOld       string
	rawNew       string
}

func extractDiffFileHeaderMeta(patchText string, parsedFiles []*gitdiff.File) ([]diffFileHeaderMeta, error) {
	//Why: Consume exact hunk body line counts from gitdiff's validated TextFragments so
	// deleted/added hunk lines resembling "--- "/"+++ " right before a subsequent hunk
	// are never misclassified as a new traditional file header.
	var allFrags []*gitdiff.TextFragment
	for _, f := range parsedFiles {
		for _, frag := range f.TextFragments {
			if err := frag.Validate(); err != nil {
				return nil, newPatchParseErrorf("invalid diff hunk: %v", err)
			}
			allFrags = append(allFrags, frag)
		}
	}

	lines := strings.Split(patchText, "\n")
	var out []diffFileHeaderMeta
	inGitHeader := false
	oldRem, newRem, fragIdx := 0, 0, 0
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSuffix(lines[i], "\r")
		if oldRem > 0 || newRem > 0 {
			switch {
			case strings.HasPrefix(line, `\ `):
				// "\ No newline at end of file" marker does not consume old/new line counts.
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
			continue
		}

		if strings.HasPrefix(line, "diff --git ") {
			out = append(out, diffFileHeaderMeta{hasGitHeader: true})
			inGitHeader = true
			continue
		}
		if strings.HasPrefix(line, "@@ -") {
			inGitHeader = false
			if fragIdx >= len(allFrags) {
				return nil, newPatchParseError("unexpected diff hunk header beyond parsed fragments")
			}
			oldRem = int(allFrags[fragIdx].OldLines)
			newRem = int(allFrags[fragIdx].NewLines)
			fragIdx++
			continue
		}
		if inGitHeader && strings.HasPrefix(line, "+++ ") {
			inGitHeader = false
			continue
		}
		if !inGitHeader && strings.HasPrefix(line, "--- ") && i+2 < len(lines) &&
			strings.HasPrefix(strings.TrimSuffix(lines[i+1], "\r"), "+++ ") &&
			strings.HasPrefix(strings.TrimSuffix(lines[i+2], "\r"), "@@ -") {
			rawOld, err := parseTraditionalHeaderPath(line[4:])
			if err != nil {
				return nil, err
			}
			rawNew, err := parseTraditionalHeaderPath(strings.TrimSuffix(lines[i+1], "\r")[4:])
			if err != nil {
				return nil, err
			}
			out = append(out, diffFileHeaderMeta{rawOld: rawOld, rawNew: rawNew})
			i++
		}
	}
	if fragIdx != len(allFrags) {
		return nil, newPatchParseErrorf("diff hunk count mismatch (parsed %d fragments, matched %d)", len(allFrags), fragIdx)
	}
	return out, nil
}

func parseTraditionalHeaderPath(rest string) (string, error) {
	if tab := strings.IndexByte(rest, '\t'); tab >= 0 {
		rest = rest[:tab]
	}
	rest = strings.TrimSpace(rest)
	if strings.HasPrefix(rest, `"`) {
		unquoted, err := strconv.Unquote(rest)
		if err != nil {
			return "", newPatchParseErrorf("invalid quoted diff path %q: %v", rest, err)
		}
		return unquoted, nil
	}
	return rest, nil
}

func classifyGitDiffFile(f *gitdiff.File, meta diffFileHeaderMeta) (patchOp, string, error) {
	oldName, newName := f.OldName, f.NewName
	if !meta.hasGitHeader {
		oldName, newName = meta.rawOld, meta.rawNew
	}
	isOldNull := f.IsNew || oldName == "" || oldName == "/dev/null"
	isNewNull := f.IsDelete || newName == "" || newName == "/dev/null"
	if isOldNull && isNewNull {
		return "", "", newPatchParseError("patch cannot have both --- /dev/null and +++ /dev/null")
	}
	//Why: Without a "diff --git" header (or paired a/+b/ modify paths), preserve create/delete
	// paths verbatim so traditional diffs targeting real a/ or b/ directories are not misrouted.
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
	if !meta.hasGitHeader && strings.HasPrefix(oldName, "a/") && strings.HasPrefix(newName, "b/") {
		//Why: Only strip a/ and b/ on traditional modify headers when they form a canonical
		// pair, preserving real paths starting with a/ or b/.
		oldName = strings.TrimPrefix(oldName, "a/")
		newName = strings.TrimPrefix(newName, "b/")
	}
	oldRel, err := sanitizePatchRelPath(oldName)
	if err != nil {
		return "", "", err
	}
	newRel, err := sanitizePatchRelPath(newName)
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
