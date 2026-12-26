package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// ListInbox lists available asset files and subdirectories inside inboxDir (or subDir beneath it),
// skipping dotfiles and in-flight *.partial sync files.
func (s *Service) ListInbox(inboxDir, subDir string, maxDepth, maxEntries int) (*InboxListResult, error) {
	if strings.TrimSpace(inboxDir) == "" {
		return nil, errors.New("assets inbox is not configured")
	}
	inboxGuard, err := security.NewPathGuard(inboxDir, config.UnrestrictedAllowlist())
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
	if afterInboxResolveDirHook != nil {
		afterInboxResolveDirHook()
	}
	//Why: Pin the resolved inbox directory via fd-anchored *os.Root descent instead of
	// walking the resolved path string so an ancestor symlink swap after ResolveDir cannot
	// redirect ListInbox outside the inbox root.
	targetRoot, err := openPinnedDirUnderRoot(inboxGuard.Root(), resolved)
	if err != nil {
		return nil, fmt.Errorf("pin inbox directory %q: %w", subDir, err)
	}
	defer func() { _ = targetRoot.Close() }()

	relBase, err := filepath.Rel(inboxGuard.Root(), resolved)
	if err != nil {
		return nil, fmt.Errorf("compute relative inbox path: %w", err)
	}
	relBase = filepath.ToSlash(relBase)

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

	walkErr := fs.WalkDir(targetRoot.FS(), ".", func(relPath string, d fs.DirEntry, err error) error {
		if err != nil {
			if relPath == "." {
				return err
			}
			return nil
		}
		if relPath == "." {
			return nil
		}
		name := d.Name()
		if strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() && isPartialSyncFile(name) {
			return nil
		}

		depth := strings.Count(relPath, "/") + 1
		fullRel := relPath
		if relBase != "" && relBase != "." {
			fullRel = path.Join(relBase, relPath)
		}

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
		if info, infoErr := targetRoot.Lstat(filepath.FromSlash(relPath)); infoErr == nil {
			modTime = info.ModTime().UTC()
			if info.Mode()&os.ModeSymlink != 0 {
				entryType = "symlink"
			} else if info.IsDir() {
				entryType = "dir"
			} else {
				entryType = "file"
				size = info.Size()
			}
		}

		entries = append(entries, InboxEntry{
			Name:    name,
			Path:    fullRel,
			Type:    entryType,
			Size:    size,
			ModTime: modTime,
		})

		if d.IsDir() && depth >= maxDepth {
			return fs.SkipDir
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
	//Why: Reject traversal (".."), hidden segments, and invalid destination segments up front
	// before path.Dir/path.Base splitting so non-canonical paths cannot silently redirect across repos.
	if err := validateAssetRelPath(cleanedDest, true); err != nil {
		return nil, fmt.Errorf("invalid destination path %q: %w", dest, err)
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

	inboxGuard, err := security.NewPathGuard(inboxDir, config.UnrestrictedAllowlist())
	if err != nil {
		return nil, fmt.Errorf("initialize inbox guard: %w", err)
	}
	//Why: Use OpenWithinRoot so depth-3 assets inside inbox/outbox (e.g. a/b/c.txt) are not
	// misinterpreted as a 3-segment <host>/<owner>/<repo> workspace root.
	srcFile, srcResolved, err := inboxGuard.OpenWithinRoot(trimmedSrc)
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

	//Why: Pin repoRoot by descending from the trusted workspace root segment-by-segment
	// so an ancestor symlink swap on <root>/<host>/<owner> cannot escape workspace confinement.
	destRoot, err := security.OpenSafeOSRootUnderBase(s.guard.Root(), repoRoot)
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

	written, overwritten, err := atomicCopyToPinnedDir(parentRoot, pinnedCopySpec{
		destBaseName:  destBaseName,
		destLabel:     dest,
		destKind:      "destination",
		sourceLabel:   source,
		sourceKind:    "inbox source",
		assetKind:     "imported asset",
		tmpPrefix:     ".import-asset-",
		maxBytesField: "max_import_bytes",
		maxBytes:      maxBytes,
		overwrite:     overwrite,
	}, srcFile)
	if err != nil {
		return nil, err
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
