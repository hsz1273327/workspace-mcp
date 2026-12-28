package workspace

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	// MaxEditFilePayloadBytes is the aggregate byte budget across all Content,
	// Target, and Replacement fields in a single edit_file call (matches MaxPatchBytes).
	MaxEditFilePayloadBytes = MaxPatchBytes
	// MaxEditFileEditsPerFile bounds sequential search-and-replace edits per file
	// to prevent O(edits * fileSize) CPU amplification.
	MaxEditFileEditsPerFile = 100
	// MaxEditFileTotalEdits bounds the aggregate number of edits across all files in one call.
	MaxEditFileTotalEdits = 200
)

// TextEdit describes one literal search-and-replace operation within a file.
type TextEdit struct {
	Target      string `json:"target" jsonschema:"Exact literal text to find in the file (must be non-empty)"`
	Replacement string `json:"replacement" jsonschema:"Replacement text (may be empty to delete target)"`
	ReplaceAll  bool   `json:"replace_all,omitempty" jsonschema:"If true, replace every occurrence of target; default false requires a single unique match"`
}

// EditFileOperation describes one create, modify, or delete file operation inside edit_file.
type EditFileOperation struct {
	Path      string     `json:"path" jsonschema:"Repository-relative file path (no leading /, no .., no .git/)"`
	Operation string     `json:"operation" jsonschema:"File operation: modify, create, or delete"`
	Edits     []TextEdit `json:"edits,omitempty" jsonschema:"Ordered list of exact search-and-replace edits (required when operation=modify)"`
	Content   string     `json:"content,omitempty" jsonschema:"Full file contents when operation=create (may be empty to create an empty file)"`
}

// EditFileSummary describes the per-file outcome of edit_file.
type EditFileSummary struct {
	Path         string `json:"path"`
	Operation    string `json:"operation"`
	EditsApplied int    `json:"edits_applied"`
	LinesAdded   int    `json:"lines_added"`
	LinesRemoved int    `json:"lines_removed"`
	SizeBytes    int64  `json:"size_bytes"`
}

// EditFileResult is returned by Service.EditFile.
type EditFileResult struct {
	WorkDir      string            `json:"work_dir"`
	Project      string            `json:"project,omitempty"`
	Alias        string            `json:"alias,omitempty"`
	DryRun       bool              `json:"dry_run"`
	Files        []EditFileSummary `json:"files"`
	TotalEdits   int               `json:"total_edits"`
	TotalAdded   int               `json:"total_added"`
	TotalRemoved int               `json:"total_removed"`
}

// EditFile validates all structured file operations (create, modify, delete) in memory
// inside an fd-pinned os.Root/SafeRoot confined to workDir and atomically commits them
// through the shared patch_io.go stagedFilePatch pipeline.
func (s *Service) EditFile(workDir string, ops []EditFileOperation, dryRun bool) (*EditFileResult, error) {
	if strings.TrimSpace(workDir) == "" {
		return nil, newPatchInvalidInputError("work_dir is required")
	}
	if len(ops) == 0 {
		return nil, newPatchInvalidInputError("files cannot be empty")
	}
	if len(ops) > MaxPatchFiles {
		return nil, newPatchInvalidInputErrorf("edit_file targets %d files, exceeding maximum of %d files", len(ops), MaxPatchFiles)
	}
	if err := validateEditFileBudgets(ops); err != nil {
		return nil, err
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
		return nil, newPatchPolicyError(fmt.Sprintf("refusing to edit files inside .git metadata directory %q", workDir), nil)
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("stat work_dir %q: %w", workDir, err)
	}
	if !dirInfo.IsDir() {
		return nil, newPatchInvalidInputErrorf("work_dir %q is not a directory", workDir)
	}

	//Why: Reuse the exact same fd-pinned SafeRoot and commitStagedPatches pipeline as
	// ApplyPatch so edit_file inherits 100% identical symlink-swap, .git/, size-cap, and
	// atomic rollback guarantees with zero security drift.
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

	seenPaths := make(map[string]struct{}, len(ops))
	parentDirs := make(map[string]struct{}, len(ops))
	staged := make([]stagedFilePatch, 0, len(ops))
	for _, op := range ops {
		if strings.TrimSpace(op.Path) == "" {
			return nil, newPatchInvalidInputError("edit_file path cannot be empty")
		}
		relPath, pathErr := sanitizePatchRelPath(op.Path)
		if pathErr != nil {
			return nil, pathErr
		}
		//Why: Fold case after slash normalization so case-insensitive filesystems cannot
		// stage colliding targets such as Foo.go and foo.go in the same atomic batch.
		canonKey := strings.ToLower(path.Clean(filepath.ToSlash(relPath)))
		if _, dup := seenPaths[canonKey]; dup {
			return nil, newPatchInvalidInputErrorf("edit_file targets %q more than once", relPath)
		}
		//Why: Reject cross-operation file/directory hierarchy collisions (e.g. creating "a"
		// and "a/b" in the same batch) during staging so dry_run matches commit behavior.
		if _, isParent := parentDirs[canonKey]; isParent {
			return nil, newPatchInvalidInputErrorf("edit_file path conflict: %q is a parent directory of another operation", relPath)
		}
		for anc := path.Dir(canonKey); anc != "." && anc != "/"; anc = path.Dir(anc) {
			if _, isFile := seenPaths[anc]; isFile {
				return nil, newPatchInvalidInputErrorf("edit_file path conflict: %q conflicts with file %q in the same batch", relPath, anc)
			}
			parentDirs[anc] = struct{}{}
		}
		seenPaths[canonKey] = struct{}{}

		st, stageErr := stageEditFileOp(root, safeRoot, relPath, op)
		if stageErr != nil {
			return nil, stageErr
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

	summaries := make([]EditFileSummary, 0, len(staged))
	totalEdits := 0
	totalAdded := 0
	totalRemoved := 0
	for _, st := range staged {
		summaries = append(summaries, EditFileSummary{
			Path:         st.relPath,
			Operation:    string(st.op),
			EditsApplied: st.hunks,
			LinesAdded:   st.linesAdded,
			LinesRemoved: st.linesRemoved,
			SizeBytes:    int64(len(st.newBytes)),
		})
		totalEdits += st.hunks
		totalAdded += st.linesAdded
		totalRemoved += st.linesRemoved
	}

	return &EditFileResult{
		WorkDir:      filepath.ToSlash(relWorkDir),
		Project:      proj,
		Alias:        security.WorkspaceAlias(proj),
		DryRun:       dryRun,
		Files:        summaries,
		TotalEdits:   totalEdits,
		TotalAdded:   totalAdded,
		TotalRemoved: totalRemoved,
	}, nil
}

func stageEditFileOp(root *os.Root, safeRoot *security.SafeRoot, relPath string, op EditFileOperation) (stagedFilePatch, error) {
	if err := rejectSymlinksInChain(root, relPath); err != nil {
		return stagedFilePatch{}, err
	}

	switch patchOp(strings.ToLower(strings.TrimSpace(op.Operation))) {
	case patchOpCreate:
		if len(op.Edits) > 0 {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("create operation for %q cannot specify edits", relPath)
		}
		if _, err := root.Lstat(relPath); err == nil {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("cannot create %q: file already exists", relPath)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return stagedFilePatch{}, fmt.Errorf("lstat %q: %w", relPath, err)
		}
		newBytes := []byte(op.Content)
		if len(newBytes) > MaxPatchFileBytes {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("created file %q size %d bytes exceeds maximum %d bytes", relPath, len(newBytes), MaxPatchFileBytes)
		}
		return stagedFilePatch{
			relPath:    relPath,
			op:         patchOpCreate,
			origMode:   0o644,
			newBytes:   newBytes,
			linesAdded: countTextLines(newBytes),
		}, nil

	case patchOpDelete:
		if len(op.Edits) > 0 || op.Content != "" {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("delete operation for %q cannot specify edits or content", relPath)
		}
		origBytes, origMode, err := readRegularFileFromRoot(safeRoot, relPath)
		if err != nil {
			return stagedFilePatch{}, err
		}
		return stagedFilePatch{
			relPath:      relPath,
			op:           patchOpDelete,
			origBytes:    origBytes,
			origMode:     origMode,
			linesRemoved: countTextLines(origBytes),
		}, nil

	case patchOpModify:
		if op.Content != "" {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("modify operation for %q cannot specify content; use edits", relPath)
		}
		if len(op.Edits) == 0 {
			return stagedFilePatch{}, newPatchInvalidInputErrorf("modify operation for %q requires at least one edit", relPath)
		}
		origBytes, origMode, err := readRegularFileFromRoot(safeRoot, relPath)
		if err != nil {
			return stagedFilePatch{}, err
		}
		newBytes, editsApplied, added, removed, err := applyTextEdits(relPath, origBytes, op.Edits)
		if err != nil {
			return stagedFilePatch{}, err
		}
		return stagedFilePatch{
			relPath:      relPath,
			op:           patchOpModify,
			origBytes:    origBytes,
			origMode:     origMode,
			newBytes:     newBytes,
			hunks:        editsApplied,
			linesAdded:   added,
			linesRemoved: removed,
		}, nil

	default:
		return stagedFilePatch{}, newPatchInvalidInputErrorf("unsupported edit_file operation %q for %q (must be create, modify, or delete)", op.Operation, relPath)
	}
}

func applyTextEdits(relPath string, orig []byte, edits []TextEdit) ([]byte, int, int, int, error) {
	cur := string(orig)
	totalApplied := 0

	for i, ed := range edits {
		if ed.Target == "" {
			return nil, 0, 0, 0, newPatchInvalidInputErrorf("%s: edit %d target cannot be empty", relPath, i+1)
		}
		count := strings.Count(cur, ed.Target)
		if count == 0 {
			return nil, 0, 0, 0, newPatchContextMismatchErrorf("%s: edit %d target not found", relPath, i+1)
		}
		if count > 1 && !ed.ReplaceAll {
			return nil, 0, 0, 0, newPatchContextMismatchErrorf("%s: edit %d target matched %d times (set replace_all=true or provide more surrounding context)", relPath, i+1, count)
		}
		appliedCount := 1
		if ed.ReplaceAll {
			appliedCount = count
		}
		//Why: Enforce MaxPatchFileBytes before allocating the replacement string so
		// replace_all cannot amplify memory usage past the configured file size cap.
		projectedSize := int64(len(cur)) + int64(len(ed.Replacement)-len(ed.Target))*int64(appliedCount)
		if projectedSize > MaxPatchFileBytes {
			return nil, 0, 0, 0, newPatchInvalidInputErrorf("edited file %q size %d bytes exceeds maximum %d bytes", relPath, projectedSize, MaxPatchFileBytes)
		}
		if ed.ReplaceAll {
			cur = strings.ReplaceAll(cur, ed.Target, ed.Replacement)
		} else {
			cur = strings.Replace(cur, ed.Target, ed.Replacement, 1)
		}
		totalApplied += appliedCount
	}

	updated := []byte(cur)
	totalAdded, totalRemoved := diffContentLines(orig, updated)
	return updated, totalApplied, totalAdded, totalRemoved, nil
}

func validateEditFileBudgets(ops []EditFileOperation) error {
	var totalBytes int64
	totalEdits := 0
	for _, op := range ops {
		if len(op.Edits) > MaxEditFileEditsPerFile {
			return newPatchInvalidInputErrorf("edit_file specifies %d edits for %q, exceeding maximum of %d edits per file", len(op.Edits), op.Path, MaxEditFileEditsPerFile)
		}
		totalEdits += len(op.Edits)
		if totalEdits > MaxEditFileTotalEdits {
			return newPatchInvalidInputErrorf("edit_file specifies more than maximum %d total edits", MaxEditFileTotalEdits)
		}
		totalBytes += int64(len(op.Content))
		for _, ed := range op.Edits {
			totalBytes += int64(len(ed.Target)) + int64(len(ed.Replacement))
		}
		if totalBytes > MaxEditFilePayloadBytes {
			return newPatchInvalidInputErrorf("edit_file aggregate payload exceeds maximum %d bytes", MaxEditFilePayloadBytes)
		}
	}
	return nil
}

// diffContentLines computes exact minimal added/removed line counts between old and new
// file bytes using a bounded Myers O((n+m)*d) forward diff after trimming common prefix/suffix.
func diffContentLines(oldBytes, newBytes []byte) (added, removed int) {
	if bytes.Equal(oldBytes, newBytes) {
		return 0, 0
	}
	oldLines, _ := splitLines(oldBytes)
	newLines, _ := splitLines(newBytes)
	prefix := 0
	for prefix < len(oldLines) && prefix < len(newLines) && oldLines[prefix] == newLines[prefix] {
		prefix++
	}
	oldEnd, newEnd := len(oldLines), len(newLines)
	for oldEnd > prefix && newEnd > prefix && oldLines[oldEnd-1] == newLines[newEnd-1] {
		oldEnd--
		newEnd--
	}
	oldMid := oldLines[prefix:oldEnd]
	newMid := newLines[prefix:newEnd]
	n, m := len(oldMid), len(newMid)
	if n == 0 || m == 0 {
		return m, n
	}
	//Why: Compute true file-level line diff counts so replace_all with multiple matches on
	// the same line (or across distant lines) reports exact diff statistics instead of
	// multiplying a per-occurrence delta; cap d at maxD to stay bounded on huge rewrites.
	const maxD = 1024
	const maxDiffComparisons = 200_000
	limit := n + m
	if limit > maxD {
		limit = maxD
	}
	v := make([]int, 2*limit+1)
	offset := limit
	budget := maxDiffComparisons
	for d := 0; d <= limit; d++ {
		for k := -d; k <= d; k += 2 {
			budget--
			if budget < 0 {
				return m, n
			}
			var x int
			if k == -d || (k != d && v[offset+k-1] < v[offset+k+1]) {
				x = v[offset+k+1]
			} else {
				x = v[offset+k-1] + 1
			}
			y := x - k
			for x < n && y < m && oldMid[x] == newMid[y] {
				budget--
				if budget < 0 {
					return m, n
				}
				x++
				y++
			}
			v[offset+k] = x
			if x == n && y == m {
				return (d + m - n) / 2, (d + n - m) / 2
			}
		}
	}
	return m, n
}

func countTextLines(b []byte) int {
	lines, _ := splitLines(b)
	return len(lines)
}
