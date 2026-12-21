package workspace

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// ListInbox lists available asset files and subdirectories inside inboxDir (or subDir beneath it),
// skipping dotfiles and in-flight *.partial sync files.
func (s *Service) ListInbox(inboxDir, subDir string, maxDepth, maxEntries int) (*InboxListResult, error) {
	if strings.TrimSpace(inboxDir) == "" {
		return nil, errors.New("assets inbox is not configured")
	}
	inboxGuard, err := security.NewPathGuard(inboxDir, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize inbox guard: %w", err)
	}
	target := "."
	trimmedSub := strings.TrimSpace(subDir)
	if trimmedSub != "" {
		if hasHiddenPathSegment(trimmedSub) {
			return nil, fmt.Errorf("sub_dir %q must not reference hidden dot-prefixed paths", subDir)
		}
		target = trimmedSub
	}
	resolved, err := inboxGuard.ResolveDir(target)
	if err != nil {
		return nil, err
	}
	if relSub, relErr := filepath.Rel(inboxGuard.Root(), resolved); relErr == nil && relSub != "." && hasHiddenPathSegment(relSub) {
		return nil, fmt.Errorf("sub_dir %q must not reference hidden dot-prefixed paths", subDir)
	}

	if maxDepth <= 0 {
		maxDepth = defaultInboxDepth
	}
	if maxDepth > maxInboxDepth {
		maxDepth = maxInboxDepth
	}
	if maxEntries <= 0 {
		maxEntries = defaultInboxEntries
	}
	if maxEntries > maxInboxEntries {
		maxEntries = maxInboxEntries
	}

	entries := make([]InboxEntry, 0)
	truncated := false
	stopErr := errors.New("list_inbox entry limit reached")

	walkErr := filepath.WalkDir(resolved, func(entryPath string, d fs.DirEntry, err error) error {
		if err != nil {
			if entryPath == resolved {
				return err
			}
			return nil
		}
		if entryPath == resolved {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() && isPartialSyncFile(name) {
			return nil
		}

		rel, relErr := filepath.Rel(inboxGuard.Root(), entryPath)
		if relErr != nil {
			return nil
		}
		relToStart, startRelErr := filepath.Rel(resolved, entryPath)
		if startRelErr != nil {
			return nil
		}
		depth := strings.Count(filepath.ToSlash(relToStart), "/") + 1

		if len(entries) >= maxEntries {
			truncated = true
			return stopErr
		}

		entryType := "file"
		var size int64
		var modTime time.Time
		if d.Type()&os.ModeSymlink != 0 {
			entryType = "symlink"
		} else if d.IsDir() {
			entryType = "dir"
		}
		if info, infoErr := d.Info(); infoErr == nil {
			modTime = info.ModTime().UTC()
			if entryType == "file" {
				size = info.Size()
			}
		}

		entries = append(entries, InboxEntry{
			Name:    name,
			Path:    filepath.ToSlash(rel),
			Type:    entryType,
			Size:    size,
			ModTime: modTime,
		})

		if d.IsDir() && depth >= maxDepth {
			return filepath.SkipDir
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, stopErr) {
		return nil, fmt.Errorf("list inbox directory %q: %w", subDir, walkErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	return &InboxListResult{
		SubDir:        trimmedSub,
		Entries:       entries,
		TotalReturned: len(entries),
		Truncated:     truncated,
	}, nil
}

// ImportAsset copies a single regular file from inboxDir/<source> into a validated repository
// destination path (accepting dot-free ws_... aliases or canonical <host>/<owner>/<repo>/... paths)
// using an atomic temp-file write (os.Link when overwrite=false; os.Rename when overwrite=true).
func (s *Service) ImportAsset(inboxDir, source, dest string, maxBytes int64, overwrite bool) (*ImportAssetResult, error) {
	if strings.TrimSpace(inboxDir) == "" {
		return nil, errors.New("assets inbox is not configured")
	}
	if strings.HasSuffix(source, " ") {
		return nil, fmt.Errorf("invalid source asset path %q: trailing space is not permitted", source)
	}
	if strings.HasSuffix(dest, " ") {
		return nil, fmt.Errorf("invalid destination path %q: trailing space is not permitted", dest)
	}
	trimmedSrc := strings.TrimSpace(source)
	if trimmedSrc == "" || trimmedSrc == "." {
		return nil, errors.New("source asset path cannot be empty")
	}
	if hasHiddenPathSegment(trimmedSrc) {
		return nil, fmt.Errorf("source asset %q must not reference hidden dot-prefixed paths", source)
	}
	if err := validateAssetRelPath(trimmedSrc, false); err != nil {
		return nil, fmt.Errorf("invalid source asset path %q: %w", source, err)
	}
	if isPartialSyncFile(filepath.Base(trimmedSrc)) {
		return nil, fmt.Errorf("source asset %q is an in-flight partial sync file", source)
	}
	cleanedDest := filepath.ToSlash(strings.TrimSpace(dest))
	cleanedDest = strings.TrimRight(cleanedDest, "/")
	if cleanedDest == "" || cleanedDest == "." || cleanedDest == ".." {
		return nil, errors.New("destination path cannot be empty")
	}
	parentRel := path.Dir(cleanedDest)
	baseName := path.Base(cleanedDest)
	if err := validateAssetRelPath(baseName, true); err != nil {
		return nil, fmt.Errorf("invalid destination filename in %q: %w", dest, err)
	}
	if parentRel == "." || parentRel == "" {
		return nil, fmt.Errorf("destination %q must target a file inside a <host>/<owner>/<repo> repository", dest)
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxImportBytes
	}

	inboxGuard, err := security.NewPathGuard(inboxDir, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize inbox guard: %w", err)
	}
	srcFile, srcResolved, err := inboxGuard.Open(trimmedSrc)
	if err != nil {
		return nil, fmt.Errorf("open inbox source %q: %w", source, err)
	}
	defer func() { _ = srcFile.Close() }()

	if relSrc, relErr := filepath.Rel(inboxGuard.Root(), srcResolved); relErr == nil && hasHiddenPathSegment(relSrc) {
		return nil, fmt.Errorf("source asset %q must not reference hidden dot-prefixed paths", source)
	}
	srcStat, err := srcFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat inbox source %q: %w", source, err)
	}
	if !srcStat.Mode().IsRegular() {
		return nil, fmt.Errorf("inbox source %q is not a regular file", source)
	}
	if srcStat.Size() > maxBytes {
		return nil, fmt.Errorf("inbox source %q (%d bytes) exceeds max_import_bytes (%d)", source, srcStat.Size(), maxBytes)
	}

	// Resolve only the parent directory via PathGuard so an existing symlink at the
	// destination leaf is inspected directly via Lstat inside a pinned os.Root.
	destDir, err := s.guard.Resolve(parentRel)
	if err != nil {
		return nil, fmt.Errorf("resolve destination %q: %w", dest, err)
	}
	project := s.guard.ProjectID(destDir)
	if project == "" {
		return nil, fmt.Errorf("destination %q must target a file inside a <host>/<owner>/<repo> repository", dest)
	}
	destResolved := filepath.Join(destDir, baseName)
	repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(project))
	relDestCheck, relErr := filepath.Rel(repoRoot, destResolved)
	if relErr != nil || relDestCheck == "." || relDestCheck == ".." || strings.HasPrefix(relDestCheck, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("destination %q is outside repository %q", dest, project)
	}
	if containsGitMetadataSegment(relDestCheck) {
		return nil, fmt.Errorf("destination %q must not target .git metadata paths", dest)
	}
	if hasHiddenPathSegment(relDestCheck) {
		return nil, fmt.Errorf("destination %q must not reference hidden dot-prefixed paths (such as .git or .env)", dest)
	}
	if err := validateAssetRelPath(filepath.ToSlash(relDestCheck), true); err != nil {
		return nil, fmt.Errorf("invalid destination path %q: %w", dest, err)
	}
	relParentDir := filepath.Dir(relDestCheck)
	destBaseName := filepath.Base(relDestCheck)

	//Why: Pin repoRoot via OpenSafeOSRoot (O_NOFOLLOW + inode verification) to close symlink-swap TOCTOU.
	destRoot, err := security.OpenSafeOSRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repository root for %q: %w", dest, err)
	}
	defer func() { _ = destRoot.Close() }()

	//Why: Pin the final parent directory segment-by-segment without following in-root symlinks
	// so a concurrent swap of an intermediate directory cannot redirect writes into .git or hidden paths.
	parentRoot, closeParent, err := openOrCreateNoSymlinkParentRoot(destRoot, relParentDir)
	if err != nil {
		return nil, fmt.Errorf("open destination directory for %q: %w", dest, err)
	}
	defer closeParent()

	overwritten := false
	if existing, statErr := parentRoot.Lstat(destBaseName); statErr == nil {
		if existing.IsDir() {
			return nil, fmt.Errorf("destination %q is a directory", dest)
		}
		if existing.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("destination %q is a symlink; refusing to overwrite", dest)
		}
		if !overwrite {
			return nil, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", dest)
		}
		overwritten = true
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("check destination %q: %w", dest, statErr)
	}

	tmpFile, tmpRel, err := createRootTempFile(parentRoot, ".", ".import-asset-")
	if err != nil {
		return nil, fmt.Errorf("create temp file for %q: %w", dest, err)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = parentRoot.Remove(tmpRel)
		}
	}()

	written, copyErr := io.Copy(tmpFile, io.LimitReader(srcFile, maxBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return nil, fmt.Errorf("copy inbox source %q: %w", source, copyErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close temp file: %w", closeErr)
	}
	if written > maxBytes {
		return nil, fmt.Errorf("inbox source %q exceeds max_import_bytes (%d)", source, maxBytes)
	}
	if chmodErr := parentRoot.Chmod(tmpRel, 0o644); chmodErr != nil {
		return nil, fmt.Errorf("chmod imported asset: %w", chmodErr)
	}

	if existing, statErr := parentRoot.Lstat(destBaseName); statErr == nil {
		if existing.IsDir() {
			return nil, fmt.Errorf("destination %q is a directory", dest)
		}
		if existing.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("destination %q is a symlink; refusing to overwrite", dest)
		}
		if !overwrite {
			return nil, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", dest)
		}
		overwritten = true
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("re-check destination %q: %w", dest, statErr)
	}

	if !overwrite {
		// Use parentRoot.Link for kernel-atomic, fd-confined creation without clobbering.
		if linkErr := parentRoot.Link(tmpRel, destBaseName); linkErr != nil {
			if errors.Is(linkErr, os.ErrExist) {
				return nil, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", dest)
			}
			return nil, fmt.Errorf("finalize imported asset %q: %w", dest, linkErr)
		}
		// Keep renamed=false so deferred parentRoot.Remove(tmpRel) removes the temporary hardlink.
	} else {
		if renameErr := parentRoot.Rename(tmpRel, destBaseName); renameErr != nil {
			return nil, fmt.Errorf("finalize imported asset %q: %w", dest, renameErr)
		}
		renamed = true
	}

	finalDest := filepath.Join(repoRoot, relDestCheck)
	relSrc, srcRelErr := filepath.Rel(inboxGuard.Root(), srcResolved)
	if srcRelErr != nil {
		relSrc = trimmedSrc
	}
	relDest, destRelErr := filepath.Rel(s.guard.Root(), finalDest)
	if destRelErr != nil {
		relDest = finalDest
	}

	return &ImportAssetResult{
		Source:      filepath.ToSlash(relSrc),
		Dest:        filepath.ToSlash(relDest),
		Project:     project,
		Alias:       security.WorkspaceAlias(project),
		BytesCopied: written,
		Overwritten: overwritten,
	}, nil
}
