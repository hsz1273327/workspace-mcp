package workspace

import (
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
	parsedFiles, preamble, err := gitdiff.Parse(strings.NewReader(patchText))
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
