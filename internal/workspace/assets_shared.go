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

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// ListSharedAssets provides a unified read view across the read-only shared inbox and,
// when configured, the writable shared outbox (exposed under the virtual "outbox/" prefix).
// When outboxDir is empty, behavior is identical to ListInbox.
func (s *Service) ListSharedAssets(inboxDir, outboxDir, subDir string, maxDepth, maxEntries int) (*InboxListResult, error) {
	trimmedInbox := strings.TrimSpace(inboxDir)
	trimmedOutbox := strings.TrimSpace(outboxDir)
	if trimmedInbox == "" && trimmedOutbox == "" {
		return nil, errors.New("shared assets directory is not configured")
	}
	trimmedSub := strings.TrimSpace(subDir)
	if trimmedOutbox == "" {
		if _, isOutbox := splitOutboxVirtualPath(trimmedSub); isOutbox {
			return nil, errors.New("assets outbox is not configured")
		}
		return s.ListInbox(trimmedInbox, subDir, maxDepth, maxEntries)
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

	if relOutbox, isOutbox := splitOutboxVirtualPath(trimmedSub); isOutbox {
		res, err := s.ListInbox(trimmedOutbox, relOutbox, maxDepth, maxEntries)
		if err != nil {
			return nil, err
		}
		for i := range res.Entries {
			res.Entries[i].Path = outboxVirtualPrefix + "/" + res.Entries[i].Path
			res.Entries[i].Scope = outboxVirtualPrefix
		}
		res.SubDir = trimmedSub
		return res, nil
	}

	if relInbox, isInbox := splitInboxVirtualPath(trimmedSub); isInbox {
		if trimmedInbox == "" {
			return nil, errors.New("assets inbox is not configured")
		}
		res, err := s.ListInbox(trimmedInbox, relInbox, maxDepth, maxEntries)
		if err != nil {
			return nil, err
		}
		for i := range res.Entries {
			res.Entries[i].Scope = "inbox"
			if needsInboxVirtualPrefix(res.Entries[i].Path) {
				res.Entries[i].Path = inboxVirtualPrefix + "/" + res.Entries[i].Path
			}
		}
		res.SubDir = trimmedSub
		return res, nil
	}

	if trimmedSub != "" && trimmedSub != "." {
		if trimmedInbox == "" {
			return nil, errors.New("assets inbox is not configured")
		}
		res, err := s.ListInbox(trimmedInbox, trimmedSub, maxDepth, maxEntries)
		if err != nil {
			return nil, err
		}
		for i := range res.Entries {
			res.Entries[i].Scope = "inbox"
		}
		return res, nil
	}

	// Root listing: merge inbox (when configured) and outbox ("outbox/..." virtual namespace).
	entries := make([]InboxEntry, 0)
	truncated := false

	if trimmedInbox != "" {
		inboxRes, err := s.ListInbox(trimmedInbox, "", maxDepth, maxEntries)
		if err != nil {
			return nil, err
		}
		for i := range inboxRes.Entries {
			inboxRes.Entries[i].Scope = "inbox"
			if needsInboxVirtualPrefix(inboxRes.Entries[i].Path) {
				inboxRes.Entries[i].Path = inboxVirtualPrefix + "/" + inboxRes.Entries[i].Path
			}
		}
		entries = append(entries, inboxRes.Entries...)
		truncated = truncated || inboxRes.Truncated
	}

	if remaining := maxEntries - len(entries); remaining > 0 {
		if _, statErr := os.Stat(trimmedOutbox); statErr == nil {
			outboxRes, err := s.ListInbox(trimmedOutbox, "", maxDepth, remaining)
			if err != nil {
				return nil, err
			}
			for i := range outboxRes.Entries {
				outboxRes.Entries[i].Path = outboxVirtualPrefix + "/" + outboxRes.Entries[i].Path
				outboxRes.Entries[i].Scope = outboxVirtualPrefix
			}
			entries = append(entries, outboxRes.Entries...)
			truncated = truncated || outboxRes.Truncated
		} else if !os.IsNotExist(statErr) && trimmedInbox == "" {
			return nil, fmt.Errorf("stat assets outbox: %w", statErr)
		}
	} else {
		// Check whether outbox has any visible entries so Truncated is accurate.
		if _, statErr := os.Stat(trimmedOutbox); statErr == nil {
			if probe, err := s.ListInbox(trimmedOutbox, "", maxDepth, 1); err == nil && len(probe.Entries) > 0 {
				truncated = true
			}
		}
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

// ImportAssetFromShared copies a regular file from either the read-only shared inbox
// (bare relative paths) or the shared outbox ("outbox/<rel>" paths when outboxDir is set)
// into a validated repository destination path.
func (s *Service) ImportAssetFromShared(inboxDir, outboxDir, source, dest string, maxBytes int64, overwrite bool) (*ImportAssetResult, error) {
	trimmedOutbox := strings.TrimSpace(outboxDir)
	trimmedSrc := strings.TrimSpace(source)
	if relInbox, isInbox := splitInboxVirtualPath(trimmedSrc); isInbox {
		if relInbox == "" {
			return nil, errors.New("source asset path cannot be empty")
		}
		return s.ImportAsset(inboxDir, relInbox, dest, maxBytes, overwrite)
	}
	if trimmedOutbox != "" {
		if relOutbox, isOutbox := splitOutboxVirtualPath(trimmedSrc); isOutbox {
			if relOutbox == "" {
				return nil, errors.New("source asset path cannot be empty")
			}
			res, err := s.ImportAsset(trimmedOutbox, relOutbox, dest, maxBytes, overwrite)
			if err != nil {
				return nil, err
			}
			res.Source = outboxVirtualPrefix + "/" + res.Source
			return res, nil
		}
	}
	return s.ImportAsset(inboxDir, source, dest, maxBytes, overwrite)
}

// ExportAsset copies a single regular file from an authorized workspace repository path
// (accepting dot-free ws_... aliases or canonical <host>/<owner>/<repo>/... paths) into
// outboxDir/<dest> using an atomic temp-file write (os.Link when overwrite=false; os.Rename
// when overwrite=true). Returned Dest is prefixed with "outbox/" so another repository can
// pass it directly to import_asset.
func (s *Service) ExportAsset(outboxDir, source, dest string, maxBytes int64, overwrite bool) (*ExportAssetResult, error) {
	if strings.TrimSpace(outboxDir) == "" {
		return nil, errors.New("assets outbox is not configured")
	}
	if strings.HasSuffix(source, " ") {
		return nil, fmt.Errorf("invalid source path %q: trailing space is not permitted", source)
	}
	if strings.HasSuffix(dest, " ") {
		return nil, fmt.Errorf("invalid destination path %q: trailing space is not permitted", dest)
	}
	trimmedSrc := strings.TrimSpace(source)
	if trimmedSrc == "" || trimmedSrc == "." {
		return nil, errors.New("source path cannot be empty")
	}
	cleanedDest := filepath.ToSlash(strings.TrimSpace(dest))
	if strings.HasPrefix(cleanedDest, "/") {
		return nil, fmt.Errorf("destination %q must be a relative path inside the shared outbox", dest)
	}
	cleanedDest = strings.TrimRight(cleanedDest, "/")
	if cleanedDest == "" || cleanedDest == "." || cleanedDest == ".." {
		return nil, errors.New("destination path cannot be empty")
	}
	if hasHiddenPathSegment(cleanedDest) {
		return nil, fmt.Errorf("destination %q must not contain hidden dot-prefixed segments", dest)
	}
	if err := validateAssetRelPath(cleanedDest, true); err != nil {
		return nil, fmt.Errorf("invalid destination path %q: %w", dest, err)
	}
	parentRel := path.Dir(cleanedDest)
	baseName := path.Base(cleanedDest)
	if err := validateAssetRelPath(baseName, true); err != nil {
		return nil, fmt.Errorf("invalid destination filename in %q: %w", dest, err)
	}
	if isPartialSyncFile(baseName) {
		return nil, fmt.Errorf("destination %q must not use the reserved .partial sync suffix", dest)
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxExportBytes
	}

	srcFile, srcResolved, err := s.guard.Open(trimmedSrc)
	if err != nil {
		return nil, fmt.Errorf("open workspace source %q: %w", source, err)
	}
	defer func() { _ = srcFile.Close() }()

	project := s.guard.ProjectID(srcResolved)
	if project == "" {
		return nil, fmt.Errorf("source %q must target a file inside a <host>/<owner>/<repo> repository", source)
	}
	srcStat, err := srcFile.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat workspace source %q: %w", source, err)
	}
	if !srcStat.Mode().IsRegular() {
		return nil, fmt.Errorf("workspace source %q is not a regular file", source)
	}
	repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(project))
	relSrc, err := filepath.Rel(repoRoot, srcResolved)
	if err != nil || relSrc == "." || relSrc == ".." || strings.HasPrefix(relSrc, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("source %q is outside repository %q", source, project)
	}
	//Why: Check hidden dot-prefixed segments across the full root-relative path (not just relSrc)
	// so hidden <host>/<owner>/<repo> segments cannot bypass the hidden-source guard.
	if fullRelSrc, fullErr := filepath.Rel(s.guard.Root(), srcResolved); fullErr == nil && hasHiddenPathSegment(fullRelSrc) {
		return nil, fmt.Errorf("source %q must not reference hidden dot-prefixed paths (such as .git or .env)", source)
	}
	for _, seg := range strings.Split(filepath.ToSlash(relSrc), "/") {
		if strings.HasPrefix(seg, ".") {
			return nil, fmt.Errorf("source %q must not reference hidden dot-prefixed paths (such as .git or .env)", source)
		}
	}
	if err := validateAssetRelPath(filepath.ToSlash(relSrc), true); err != nil {
		return nil, fmt.Errorf("invalid source path %q: %w", source, err)
	}
	if srcStat.Size() > maxBytes {
		return nil, fmt.Errorf("workspace source %q (%d bytes) exceeds max_export_bytes (%d)", source, srcStat.Size(), maxBytes)
	}

	outboxGuard, err := security.NewPathGuard(outboxDir, config.UnrestrictedAllowlist())
	if err != nil {
		return nil, fmt.Errorf("initialize outbox guard: %w", err)
	}

	// Resolve only the parent directory via PathGuard so an existing symlink at the
	// destination leaf is inspected directly via Lstat inside a pinned os.Root.
	destDir, err := outboxGuard.Resolve(parentRel)
	if err != nil {
		return nil, fmt.Errorf("resolve outbox destination %q: %w", dest, err)
	}
	destResolved := filepath.Join(destDir, baseName)
	relDestCheck, relErr := filepath.Rel(outboxGuard.Root(), destResolved)
	if relErr != nil || relDestCheck == "." || relDestCheck == ".." || strings.HasPrefix(relDestCheck, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("destination %q is outside outbox root", dest)
	}
	//Why: Re-validate the post-symlink-resolution destination path so a symlinked parent
	// directory inside outbox (e.g. reports -> .git or reports -> .hidden) cannot bypass
	// the hidden/dot-segment and .git metadata checks applied to the raw dest string.
	relDestSlash := filepath.ToSlash(relDestCheck)
	if containsGitMetadataSegment(relDestSlash) || hasHiddenPathSegment(relDestSlash) {
		return nil, fmt.Errorf("destination %q resolves to hidden or .git metadata path", dest)
	}
	if err := validateAssetRelPath(relDestSlash, true); err != nil {
		return nil, fmt.Errorf("resolved destination %q is invalid: %w", dest, err)
	}
	relParentDir := filepath.Dir(relDestCheck)
	destBaseName := filepath.Base(relDestCheck)

	//Why: Pin outbox root by descending from the filesystem/volume root segment-by-segment
	// (creating any missing leaf directories via the pinned ancestor handle) so an ancestor
	// symlink swap above outboxDir can neither escape confinement nor trigger out-of-root mkdir.
	destRoot, err := openOrCreatePinnedOutboxRoot(outboxGuard.Root())
	if err != nil {
		return nil, fmt.Errorf("open outbox root for %q: %w", dest, err)
	}
	defer func() { _ = destRoot.Close() }()

	//Why: Pin the final parent directory segment-by-segment without following in-root symlinks
	// so a concurrent swap of an intermediate directory cannot redirect writes into hidden or unrelated paths.
	parentRoot, closeParent, err := openOrCreateNoSymlinkParentRoot(destRoot, relParentDir)
	if err != nil {
		return nil, fmt.Errorf("open outbox destination directory for %q: %w", dest, err)
	}
	defer closeParent()

	written, overwritten, err := atomicCopyToPinnedDir(parentRoot, pinnedCopySpec{
		destBaseName:  destBaseName,
		destLabel:     dest,
		destKind:      "outbox destination",
		sourceLabel:   source,
		sourceKind:    "workspace source",
		assetKind:     "exported asset",
		tmpPrefix:     ".export-asset-",
		maxBytesField: "max_export_bytes",
		maxBytes:      maxBytes,
		overwrite:     overwrite,
	}, srcFile)
	if err != nil {
		return nil, err
	}

	finalDest := filepath.Join(outboxGuard.Root(), relDestCheck)
	relSrc, srcRelErr := filepath.Rel(s.guard.Root(), srcResolved)
	if srcRelErr != nil {
		relSrc = trimmedSrc
	}
	relDest, destRelErr := filepath.Rel(outboxGuard.Root(), finalDest)
	if destRelErr != nil {
		relDest = cleanedDest
	}

	return &ExportAssetResult{
		Source:      filepath.ToSlash(relSrc),
		Dest:        outboxVirtualPrefix + "/" + filepath.ToSlash(relDest),
		Project:     project,
		Alias:       s.safeAlias(project),
		BytesCopied: written,
		Overwritten: overwritten,
	}, nil
}

func openOrCreatePinnedOutboxRoot(outboxRoot string) (*os.Root, error) {
	if root, err := security.OpenSafeOSRootUnderFSRoot(outboxRoot); err == nil {
		return root, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	clean := filepath.Clean(outboxRoot)
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		if ancestorRoot, err := security.OpenSafeOSRootUnderFSRoot(parent); err == nil {
			rel, relErr := filepath.Rel(parent, clean)
			if relErr != nil {
				_ = ancestorRoot.Close()
				return nil, relErr
			}
			leafRoot, closeLeaf, mkErr := openOrCreateNoSymlinkParentRoot(ancestorRoot, rel)
			if mkErr != nil {
				_ = ancestorRoot.Close()
				return nil, mkErr
			}
			if leafRoot != ancestorRoot {
				_ = ancestorRoot.Close()
			}
			_ = closeLeaf
			return leafRoot, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		cur = parent
	}
	return security.OpenSafeOSRootUnderFSRoot(clean)
}

func needsInboxVirtualPrefix(relPath string) bool {
	return relPath == outboxVirtualPrefix ||
		strings.HasPrefix(relPath, outboxVirtualPrefix+"/") ||
		relPath == inboxVirtualPrefix ||
		strings.HasPrefix(relPath, inboxVirtualPrefix+"/")
}

func splitInboxVirtualPath(raw string) (rel string, isInbox bool) {
	slash := filepath.ToSlash(strings.TrimSpace(raw))
	for strings.HasPrefix(slash, "./") {
		slash = strings.TrimPrefix(slash, "./")
	}
	slash = strings.TrimRight(slash, "/")
	if slash == inboxVirtualPrefix {
		return "", true
	}
	prefix := inboxVirtualPrefix + "/"
	if strings.HasPrefix(slash, prefix) {
		return strings.TrimPrefix(slash, prefix), true
	}
	return "", false
}

func splitOutboxVirtualPath(raw string) (rel string, isOutbox bool) {
	slash := filepath.ToSlash(strings.TrimSpace(raw))
	for strings.HasPrefix(slash, "./") {
		slash = strings.TrimPrefix(slash, "./")
	}
	slash = strings.TrimRight(slash, "/")
	if slash == outboxVirtualPrefix {
		return "", true
	}
	prefix := outboxVirtualPrefix + "/"
	if strings.HasPrefix(slash, prefix) {
		return strings.TrimPrefix(slash, prefix), true
	}
	return "", false
}

// openOrCreateNoSymlinkParentRoot walks relParentDir segment-by-segment beneath root,
// creating missing directories while rejecting any intermediate symlink or non-directory.
// It returns a pinned *os.Root for the final parent directory and a cleanup function.
func openOrCreateNoSymlinkParentRoot(root *os.Root, relParentDir string) (*os.Root, func(), error) {
	cleaned := filepath.Clean(relParentDir)
	if cleaned == "." || cleaned == "" {
		return root, func() {}, nil
	}
	segments := strings.Split(filepath.ToSlash(cleaned), "/")
	cur := root
	closeCur := func() {}
	for _, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			closeCur()
			return nil, nil, fmt.Errorf("invalid parent directory segment %q", seg)
		}
		info, err := cur.Lstat(seg)
		if err != nil {
			if !os.IsNotExist(err) {
				closeCur()
				return nil, nil, err
			}
			if mkErr := cur.Mkdir(seg, 0o755); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				closeCur()
				return nil, nil, mkErr
			}
			info, err = cur.Lstat(seg)
			if err != nil {
				closeCur()
				return nil, nil, err
			}
		}
		if info.Mode()&os.ModeSymlink != 0 {
			closeCur()
			return nil, nil, fmt.Errorf("parent directory %q is a symlink; refusing to follow", seg)
		}
		if !info.IsDir() {
			closeCur()
			return nil, nil, fmt.Errorf("parent path %q is not a directory", seg)
		}
		//Why: os.Root.OpenRoot follows in-root symlinks; verifying Lstat(seg) against
		// next.Stat(".") via os.SameFile closes the concurrent symlink-swap TOCTOU window.
		next, err := cur.OpenRoot(seg)
		if err != nil {
			closeCur()
			return nil, nil, err
		}
		openedInfo, err := next.Stat(".")
		if err != nil || !os.SameFile(info, openedInfo) {
			_ = next.Close()
			closeCur()
			if err != nil {
				return nil, nil, err
			}
			return nil, nil, fmt.Errorf("parent directory %q changed concurrently (possible symlink swap)", seg)
		}
		closeCur()
		cur = next
		closeCur = func() { _ = cur.Close() }
	}
	return cur, closeCur, nil
}

type pinnedCopySpec struct {
	destBaseName  string
	destLabel     string
	destKind      string
	sourceLabel   string
	sourceKind    string
	assetKind     string
	tmpPrefix     string
	maxBytesField string
	maxBytes      int64
	overwrite     bool
}

// atomicCopyToPinnedDir streams src into a temporary file inside a handle-pinned parent
// directory (enforcing maxBytes) and atomically publishes it via Link (overwrite=false)
// or Rename (overwrite=true) while refusing directories and symlinks at destBaseName.
func atomicCopyToPinnedDir(parentRoot *os.Root, spec pinnedCopySpec, src io.Reader) (int64, bool, error) {
	overwritten, err := checkPinnedDestSlot(parentRoot, spec.destBaseName, spec.destLabel, "check "+spec.destKind, spec.overwrite)
	if err != nil {
		return 0, false, err
	}

	tmpFile, tmpRel, err := createRootTempFile(parentRoot, ".", spec.tmpPrefix)
	if err != nil {
		return 0, false, fmt.Errorf("create temp file for %q: %w", spec.destLabel, err)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = parentRoot.Remove(tmpRel)
		}
	}()

	written, copyErr := io.Copy(tmpFile, io.LimitReader(src, spec.maxBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return 0, false, fmt.Errorf("copy %s %q: %w", spec.sourceKind, spec.sourceLabel, copyErr)
	}
	if closeErr != nil {
		return 0, false, fmt.Errorf("close temp file: %w", closeErr)
	}
	if written > spec.maxBytes {
		return 0, false, fmt.Errorf("%s %q exceeds %s (%d)", spec.sourceKind, spec.sourceLabel, spec.maxBytesField, spec.maxBytes)
	}
	if chmodErr := parentRoot.Chmod(tmpRel, 0o644); chmodErr != nil {
		return 0, false, fmt.Errorf("chmod %s: %w", spec.assetKind, chmodErr)
	}

	rechecked, err := checkPinnedDestSlot(parentRoot, spec.destBaseName, spec.destLabel, "re-check "+spec.destKind, spec.overwrite)
	if err != nil {
		return 0, false, err
	}
	overwritten = overwritten || rechecked

	if !spec.overwrite {
		// Use parentRoot.Link for kernel-atomic, fd-confined creation without clobbering.
		if linkErr := parentRoot.Link(tmpRel, spec.destBaseName); linkErr != nil {
			if errors.Is(linkErr, os.ErrExist) {
				return 0, false, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", spec.destLabel)
			}
			return 0, false, fmt.Errorf("finalize %s %q: %w", spec.assetKind, spec.destLabel, linkErr)
		}
		// Keep renamed=false so deferred parentRoot.Remove(tmpRel) removes the temporary hardlink.
	} else {
		if renameErr := parentRoot.Rename(tmpRel, spec.destBaseName); renameErr != nil {
			return 0, false, fmt.Errorf("finalize %s %q: %w", spec.assetKind, spec.destLabel, renameErr)
		}
		renamed = true
	}
	return written, overwritten, nil
}

func checkPinnedDestSlot(parentRoot *os.Root, destBaseName, destLabel, opLabel string, overwrite bool) (bool, error) {
	existing, statErr := parentRoot.Lstat(destBaseName)
	if statErr != nil {
		if os.IsNotExist(statErr) {
			return false, nil
		}
		return false, fmt.Errorf("%s %q: %w", opLabel, destLabel, statErr)
	}
	if existing.IsDir() {
		return false, fmt.Errorf("destination %q is a directory", destLabel)
	}
	if existing.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("destination %q is a symlink; refusing to overwrite", destLabel)
	}
	if !overwrite {
		return false, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", destLabel)
	}
	return true, nil
}
