package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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
		return nil, errors.New("work_dir is required")
	}
	if len(patchText) == 0 {
		return nil, errors.New("patch cannot be empty")
	}
	if len(patchText) > MaxPatchBytes {
		return nil, fmt.Errorf("patch size %d bytes exceeds maximum allowed %d bytes", len(patchText), MaxPatchBytes)
	}

	resolvedDir, err := s.guard.Resolve(workDir)
	if err != nil {
		return nil, fmt.Errorf("resolve work_dir %q: %w", workDir, err)
	}
	proj := s.guard.ProjectID(resolvedDir)
	if proj == "" {
		return nil, fmt.Errorf("work_dir %q must target a <host>/<owner>/<repo> repository", workDir)
	}
	if relFromRoot, relErr := filepath.Rel(s.guard.Root(), resolvedDir); relErr == nil {
		for _, seg := range strings.Split(filepath.ToSlash(relFromRoot), "/") {
			if strings.EqualFold(seg, ".git") {
				return nil, fmt.Errorf("refusing to apply patch inside .git metadata directory %q", workDir)
			}
		}
	}
	dirInfo, err := os.Stat(resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("stat work_dir %q: %w", workDir, err)
	}
	if !dirInfo.IsDir() {
		return nil, fmt.Errorf("work_dir %q is not a directory", workDir)
	}

	parsed, err := parseUnifiedDiff(patchText)
	if err != nil {
		return nil, err
	}
	if len(parsed) == 0 {
		return nil, errors.New("patch contains no file operations")
	}
	if len(parsed) > MaxPatchFiles {
		return nil, fmt.Errorf("patch modifies %d files, exceeding maximum of %d files", len(parsed), MaxPatchFiles)
	}

	root, err := os.OpenRoot(resolvedDir)
	if err != nil {
		return nil, fmt.Errorf("open workspace root %q: %w", workDir, err)
	}
	defer func() { _ = root.Close() }()

	seenPaths := make(map[string]struct{}, len(parsed))
	staged := make([]stagedFilePatch, 0, len(parsed))
	for _, fp := range parsed {
		//Why: Fold case after slash normalization so case-insensitive filesystems (macOS/Windows)
		// cannot stage colliding targets such as Foo.go and foo.go in the same patch.
		canonKey := strings.ToLower(path.Clean(filepath.ToSlash(fp.relPath)))
		if _, dup := seenPaths[canonKey]; dup {
			return nil, fmt.Errorf("patch targets %q more than once", fp.relPath)
		}
		seenPaths[canonKey] = struct{}{}

		st, err := stageFilePatch(root, fp)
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

func stageFilePatch(root *os.Root, fp filePatch) (stagedFilePatch, error) {
	if err := rejectSymlinksInChain(root, fp.relPath); err != nil {
		return stagedFilePatch{}, err
	}

	switch fp.op {
	case patchOpCreate:
		if _, err := root.Lstat(fp.relPath); err == nil {
			return stagedFilePatch{}, fmt.Errorf("cannot create %q: file already exists", fp.relPath)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return stagedFilePatch{}, fmt.Errorf("lstat %q: %w", fp.relPath, err)
		}
		newBytes, added, removed, err := applyHunksToBytes(fp.relPath, nil, fp.hunks, true)
		if err != nil {
			return stagedFilePatch{}, err
		}
		if len(newBytes) > MaxPatchFileBytes {
			return stagedFilePatch{}, fmt.Errorf("created file %q size %d bytes exceeds maximum %d bytes", fp.relPath, len(newBytes), MaxPatchFileBytes)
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
		origBytes, origMode, err := readRegularFileFromRoot(root, fp.relPath)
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
				return stagedFilePatch{}, fmt.Errorf("delete patch for %q does not remove all file contents", fp.relPath)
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
			return stagedFilePatch{}, fmt.Errorf("modify patch for %q contains no hunks", fp.relPath)
		}
		origBytes, origMode, err := readRegularFileFromRoot(root, fp.relPath)
		if err != nil {
			return stagedFilePatch{}, err
		}
		newBytes, added, removed, err := applyHunksToBytes(fp.relPath, origBytes, fp.hunks, false)
		if err != nil {
			return stagedFilePatch{}, err
		}
		if len(newBytes) > MaxPatchFileBytes {
			return stagedFilePatch{}, fmt.Errorf("patched file %q size %d bytes exceeds maximum %d bytes", fp.relPath, len(newBytes), MaxPatchFileBytes)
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
		return stagedFilePatch{}, fmt.Errorf("unsupported patch operation %q for %q", fp.op, fp.relPath)
	}
}

func readRegularFileFromRoot(root *os.Root, relPath string) ([]byte, fs.FileMode, error) {
	info, err := root.Lstat(relPath)
	if err != nil {
		return nil, 0, fmt.Errorf("stat %q: %w", relPath, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return nil, 0, fmt.Errorf("refusing to patch symlink %q", relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("path %q is not a regular file", relPath)
	}
	if info.Size() > MaxPatchFileBytes {
		return nil, 0, fmt.Errorf("file %q size %d bytes exceeds maximum %d bytes", relPath, info.Size(), MaxPatchFileBytes)
	}
	f, err := root.Open(relPath)
	if err != nil {
		return nil, 0, fmt.Errorf("open %q: %w", relPath, err)
	}
	defer func() { _ = f.Close() }()

	data, err := io.ReadAll(io.LimitReader(f, MaxPatchFileBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read %q: %w", relPath, err)
	}
	if len(data) > MaxPatchFileBytes {
		return nil, 0, fmt.Errorf("file %q exceeds maximum %d bytes", relPath, MaxPatchFileBytes)
	}
	return data, info.Mode().Perm(), nil
}

// rejectSymlinksInChain checks every existing path component (parents and target)
// via root.Lstat so neither symlinks nor dangling symlinks can be traversed or overwritten.
func rejectSymlinksInChain(root *os.Root, relPath string) error {
	parts := strings.Split(relPath, "/")
	cur := ""
	for i, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse or modify symlink %q", cur)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return fmt.Errorf("parent path %q is not a directory", cur)
		}
	}
	return nil
}

func commitStagedPatches(root *os.Root, staged []stagedFilePatch) error {
	applied := make([]stagedFilePatch, 0, len(staged))
	var createdDirs []string

	rollback := func() {
		for i := len(applied) - 1; i >= 0; i-- {
			st := applied[i]
			switch st.op {
			case patchOpCreate:
				_ = root.Remove(st.relPath)
			case patchOpModify, patchOpDelete:
				_ = writeAtomicInRoot(root, st.relPath, st.origBytes, st.origMode)
			}
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			_ = root.Remove(createdDirs[i])
		}
	}

	for _, st := range staged {
		switch st.op {
		case patchOpCreate, patchOpModify:
			dirs, err := mkdirAllInRoot(root, path.Dir(st.relPath))
			createdDirs = append(createdDirs, dirs...)
			if err != nil {
				rollback()
				return fmt.Errorf("create parent directories for %q: %w", st.relPath, err)
			}
			if err := writeAtomicInRoot(root, st.relPath, st.newBytes, st.origMode); err != nil {
				rollback()
				return fmt.Errorf("write %q: %w", st.relPath, err)
			}
		case patchOpDelete:
			if err := rejectSymlinksInChain(root, st.relPath); err != nil {
				rollback()
				return fmt.Errorf("delete %q: %w", st.relPath, err)
			}
			if err := root.Remove(st.relPath); err != nil {
				rollback()
				return fmt.Errorf("delete %q: %w", st.relPath, err)
			}
		}
		applied = append(applied, st)
	}
	return nil
}

func mkdirAllInRoot(root *os.Root, dir string) ([]string, error) {
	if dir == "" || dir == "." {
		return nil, nil
	}
	parts := strings.Split(dir, "/")
	var created []string
	cur := ""
	for _, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err == nil {
			if info.Mode()&fs.ModeSymlink != 0 {
				return created, fmt.Errorf("refusing to traverse symlink directory %q", cur)
			}
			if !info.IsDir() {
				return created, fmt.Errorf("path %q exists and is not a directory", cur)
			}
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return created, err
		}
		if err := root.Mkdir(cur, 0o755); err != nil {
			return created, err
		}
		created = append(created, cur)
	}
	return created, nil
}

func writeAtomicInRoot(root *os.Root, relPath string, data []byte, perm fs.FileMode) error {
	if perm == 0 {
		perm = 0o644
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate temp suffix: %w", err)
	}
	dir := path.Dir(relPath)
	tmpName := ".workspace-mcp-patch-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if dir != "" && dir != "." {
		tmpRel = dir + "/" + tmpName
	}

	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpRel)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := root.Chmod(tmpRel, perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := rejectSymlinksInChain(root, relPath); err != nil {
		return fmt.Errorf("refusing to overwrite symlink %q: %w", relPath, err)
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		return fmt.Errorf("rename temp file into place: %w", err)
	}
	cleanupTmp = false
	return nil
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
			return nil, 0, 0, fmt.Errorf("%s: hunk %d overlaps previous hunk (expected line >= %d, got %d)", relPath, hi+1, origIdx+1, h.oldStart)
		}
		if targetIdx > len(origLines) {
			return nil, 0, 0, fmt.Errorf("%s: hunk %d starts at line %d beyond EOF (%d lines)", relPath, hi+1, h.oldStart, len(origLines))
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
					return nil, 0, 0, fmt.Errorf("%s: hunk %d context mismatch at line %d (reached EOF)", relPath, hi+1, origIdx+1)
				}
				if origLines[origIdx] != dl.text {
					return nil, 0, 0, fmt.Errorf("%s: hunk %d context mismatch at line %d: expected %q, found %q", relPath, hi+1, origIdx+1, dl.text, origLines[origIdx])
				}
				out = append(out, origLines[origIdx])
				origIdx++
				oldMatched++
				newEmitted++
			case diffDelete:
				if origIdx >= len(origLines) {
					return nil, 0, 0, fmt.Errorf("%s: hunk %d delete mismatch at line %d (reached EOF)", relPath, hi+1, origIdx+1)
				}
				if origLines[origIdx] != dl.text {
					return nil, 0, 0, fmt.Errorf("%s: hunk %d delete mismatch at line %d: expected %q, found %q", relPath, hi+1, origIdx+1, dl.text, origLines[origIdx])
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
			return nil, 0, 0, fmt.Errorf("%s: hunk %d line count mismatch (header -%d +%d, body -%d +%d)", relPath, hi+1, h.oldCount, h.newCount, oldMatched, newEmitted)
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
			return nil, errors.New("binary patches are not supported by apply_patch")
		}
		if strings.HasPrefix(line, "diff --git ") {
			i++
			for i < len(rawLines) && !strings.HasPrefix(rawLines[i], "--- ") && !strings.HasPrefix(rawLines[i], "diff --git ") {
				if strings.HasPrefix(rawLines[i], "GIT binary patch") || (strings.HasPrefix(rawLines[i], "Binary files ") && strings.HasSuffix(rawLines[i], " differ")) {
					return nil, errors.New("binary patches are not supported by apply_patch")
				}
				if strings.HasPrefix(rawLines[i], "rename from ") || strings.HasPrefix(rawLines[i], "rename to ") {
					return nil, errors.New("git rename patches are not supported; use delete + create hunks instead")
				}
				i++
			}
			if i >= len(rawLines) || strings.HasPrefix(rawLines[i], "diff --git ") {
				return nil, errors.New("patch contains file header without ---/+++ lines")
			}
			continue
		}
		if !strings.HasPrefix(line, "--- ") {
			if strings.TrimSpace(line) == "" {
				i++
				continue
			}
			return nil, fmt.Errorf("unexpected line %d in unified diff: %q", i+1, line)
		}

		oldHeader := parseDiffHeaderPath(strings.TrimPrefix(line, "--- "))
		i++
		if i >= len(rawLines) || !strings.HasPrefix(rawLines[i], "+++ ") {
			return nil, fmt.Errorf("expected +++ header after --- %s", oldHeader)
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
			return nil, fmt.Errorf("%s: unexpected line %d: %q", relPath, i+1, cur)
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
		return "", "", errors.New("patch cannot have both --- /dev/null and +++ /dev/null")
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
		return "", "", fmt.Errorf("mismatched paths in modify header (%q vs %q); use delete + create for renames", oldRel, newRel)
	}
	return patchOpModify, newRel, nil
}

func sanitizePatchRelPath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("patch target path cannot be empty")
	}
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("patch target path contains null byte")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") {
		return "", fmt.Errorf("patch target path %q must be relative to work_dir", raw)
	}
	// Reject Windows drive letters like C:\...
	if len(raw) >= 2 && raw[1] == ':' {
		return "", fmt.Errorf("patch target path %q must be relative to work_dir", raw)
	}
	slashed := strings.ReplaceAll(raw, "\\", "/")
	segs := strings.Split(slashed, "/")
	cleanSegs := make([]string, 0, len(segs))
	for _, seg := range segs {
		if seg == "" || seg == "." {
			return "", fmt.Errorf("patch target path %q contains invalid empty or '.' segment", raw)
		}
		if seg == ".." {
			return "", fmt.Errorf("patch target path %q contains forbidden '..' traversal segment", raw)
		}
		if strings.EqualFold(seg, ".git") {
			return "", fmt.Errorf("patch target path %q cannot modify .git metadata", raw)
		}
		cleanSegs = append(cleanSegs, seg)
	}
	return strings.Join(cleanSegs, "/"), nil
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
			return diffHunk{}, i, fmt.Errorf("invalid hunk line %d: %q", i+1, line)
		}
		i++
	}

	if oldSeen != oldCount || newSeen != newCount {
		return diffHunk{}, i, fmt.Errorf("truncated hunk starting at line %d (expected -%d +%d, got -%d +%d)", startIdx+1, oldCount, newCount, oldSeen, newSeen)
	}
	return h, i, nil
}

func parseHunkHeader(header string) (int, int, int, int, error) {
	// Format: @@ -oldStart[,oldCount] +newStart[,newCount] @@[ optional heading]
	if !strings.HasPrefix(header, "@@ ") {
		return 0, 0, 0, 0, fmt.Errorf("invalid hunk header %q", header)
	}
	rest := strings.TrimPrefix(header, "@@ ")
	endIdx := strings.Index(rest, " @@")
	if endIdx < 0 {
		return 0, 0, 0, 0, fmt.Errorf("unterminated hunk header %q", header)
	}
	spec := strings.TrimSpace(rest[:endIdx])
	parts := strings.Fields(spec)
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "-") || !strings.HasPrefix(parts[1], "+") {
		return 0, 0, 0, 0, fmt.Errorf("malformed hunk range %q", header)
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
			return 0, 0, fmt.Errorf("invalid start %q", r[:idx])
		}
		count, err := strconv.Atoi(r[idx+1:])
		if err != nil || count < 0 {
			return 0, 0, fmt.Errorf("invalid count %q", r[idx+1:])
		}
		return start, count, nil
	}
	start, err := strconv.Atoi(r)
	if err != nil || start < 0 {
		return 0, 0, fmt.Errorf("invalid start %q", r)
	}
	return start, 1, nil
}
