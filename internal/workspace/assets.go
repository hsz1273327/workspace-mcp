package workspace

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	maxReadImageBytes     = MaxReadImageBytes
	defaultMaxImportBytes = 50 * 1024 * 1024 // 50 MiB default cap for import_asset
	defaultMaxExportBytes = 50 * 1024 * 1024 // 50 MiB default cap for export_asset
	inboxVirtualPrefix    = "inbox"
	outboxVirtualPrefix   = "outbox"
	defaultInboxDepth     = 2
	maxInboxDepth         = 5
	defaultInboxEntries   = 200
	maxInboxEntries       = 1000
	maxSyncRespPreview    = 4096
	maxSyncRespBytes      = 1 << 20 // 1 MiB cap for parsing full sync/job-status JSON responses
	defaultSyncTimeout    = 30 * time.Second
	maxSyncTimeout        = 2 * time.Minute
)

// ReadImageResult holds validated raster image bytes and metadata returned by ReadImage.
type ReadImageResult struct {
	Path      string `json:"path"`
	Project   string `json:"project,omitempty"`
	Alias     string `json:"alias,omitempty"`
	Source    string `json:"source,omitempty"`
	MIMEType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	Data      []byte `json:"-"`
}

// InboxEntry describes a single file or directory inside the shared read-only asset inbox.
type InboxEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	Scope   string    `json:"scope,omitempty"`
	Type    string    `json:"type"`
	Size    int64     `json:"size,omitempty"`
	ModTime time.Time `json:"mod_time,omitempty"`
}

// InboxListResult holds the bounded listing returned by ListInbox.
type InboxListResult struct {
	SubDir        string       `json:"sub_dir,omitempty"`
	Entries       []InboxEntry `json:"entries"`
	TotalReturned int          `json:"total_returned"`
	Truncated     bool         `json:"truncated"`
}

// ImportAssetResult reports the outcome of copying a file from the shared inbox into a workspace repo.
type ImportAssetResult struct {
	Source      string `json:"source"`
	Dest        string `json:"dest"`
	Project     string `json:"project"`
	Alias       string `json:"alias"`
	BytesCopied int64  `json:"bytes_copied"`
	Overwritten bool   `json:"overwritten"`
}

// ExportAssetResult reports the outcome of copying a file from a workspace repo into the shared outbox.
type ExportAssetResult struct {
	Source      string `json:"source"`
	Dest        string `json:"dest"`
	Project     string `json:"project"`
	Alias       string `json:"alias"`
	BytesCopied int64  `json:"bytes_copied"`
	Overwritten bool   `json:"overwritten"`
}

// SyncInboxOptions configures an administrator-defined internal HTTP POST sync trigger
// and optional async job status polling endpoint (for example, an rclone rcd sidecar
// on the private Docker Compose network).
type SyncInboxOptions struct {
	URL              string
	StatusURL        string
	JobID            any
	Payload          string
	BasicAuthUser    string
	BasicAuthPassEnv string
	BearerTokenEnv   string
	Timeout          time.Duration
	HTTPClient       *http.Client
}

// SyncInboxResult reports the outcome of an on-demand inbox synchronization trigger
// or an asynchronous sync job status check.
type SyncInboxResult struct {
	StatusCode      int      `json:"status_code"`
	DurationMs      int64    `json:"duration_ms"`
	ResponsePreview string   `json:"response_preview,omitempty"`
	Async           bool     `json:"async,omitempty"`
	JobID           any      `json:"job_id,omitempty"`
	Finished        *bool    `json:"finished,omitempty"`
	Success         *bool    `json:"success,omitempty"`
	Error           string   `json:"error,omitempty"`
	DurationSec     *float64 `json:"duration_sec,omitempty"`
}

// ReadImage reads a bounded raster image file (PNG, JPEG, WebP, or GIF up to 5 MiB)
// inside the workspace boundary and verifies its MIME type from magic bytes.
func (s *Service) ReadImage(target string) (*ReadImageResult, error) {
	f, resolved, err := s.guard.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open image %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat image %q: %w", target, err)
	}
	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", target)
	}
	if stat.Size() == 0 {
		return nil, fmt.Errorf("image file %q is empty", target)
	}
	if stat.Size() > maxReadImageBytes {
		return nil, fmt.Errorf("image file %q exceeds maximum readable size of %d bytes", target, maxReadImageBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxReadImageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read image %q: %w", target, err)
	}
	if int64(len(data)) > maxReadImageBytes {
		return nil, fmt.Errorf("image file %q exceeds maximum readable size of %d bytes", target, maxReadImageBytes)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("image file %q is empty", target)
	}

	mimeType, err := ValidateImageBytes(target, data)
	if err != nil {
		return nil, err
	}

	rel, relErr := filepath.Rel(s.guard.Root(), resolved)
	if relErr != nil {
		rel = resolved
	}
	project := s.guard.ProjectID(resolved)
	alias := ""
	if project != "" {
		alias = security.WorkspaceAlias(project)
	}

	return &ReadImageResult{
		Path:      filepath.ToSlash(rel),
		Project:   project,
		Alias:     alias,
		Source:    "workspace",
		MIMEType:  mimeType,
		SizeBytes: int64(len(data)),
		Data:      data,
	}, nil
}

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
	trimmedSrc := strings.TrimSpace(source)
	if trimmedSrc == "" || trimmedSrc == "." {
		return nil, errors.New("source asset path cannot be empty")
	}
	if hasHiddenPathSegment(trimmedSrc) {
		return nil, fmt.Errorf("source asset %q must not reference hidden dot-prefixed paths", source)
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
	if baseName == "" || baseName == "." || baseName == ".." || strings.ContainsAny(baseName, "/\\") {
		return nil, fmt.Errorf("invalid destination filename in %q", dest)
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
	relParentDir := filepath.Dir(relDestCheck)

	destRoot, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repository root for %q: %w", dest, err)
	}
	defer func() { _ = destRoot.Close() }()

	overwritten := false
	if existing, statErr := destRoot.Lstat(relDestCheck); statErr == nil {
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

	if relParentDir != "." && relParentDir != "" {
		if mkErr := destRoot.MkdirAll(relParentDir, 0o755); mkErr != nil {
			return nil, fmt.Errorf("create destination directory for %q: %w", dest, mkErr)
		}
	}

	tmpFile, tmpRel, err := createRootTempFile(destRoot, relParentDir, ".import-asset-")
	if err != nil {
		return nil, fmt.Errorf("create temp file for %q: %w", dest, err)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = destRoot.Remove(tmpRel)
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
	if chmodErr := destRoot.Chmod(tmpRel, 0o644); chmodErr != nil {
		return nil, fmt.Errorf("chmod imported asset: %w", chmodErr)
	}

	if existing, statErr := destRoot.Lstat(relDestCheck); statErr == nil {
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
		// Use destRoot.Link for kernel-atomic, fd-confined creation without clobbering.
		if linkErr := destRoot.Link(tmpRel, relDestCheck); linkErr != nil {
			if errors.Is(linkErr, os.ErrExist) {
				return nil, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", dest)
			}
			return nil, fmt.Errorf("finalize imported asset %q: %w", dest, linkErr)
		}
		// Keep renamed=false so deferred destRoot.Remove(tmpRel) removes the temporary hardlink.
	} else {
		if renameErr := destRoot.Rename(tmpRel, relDestCheck); renameErr != nil {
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
	for _, seg := range strings.Split(cleanedDest, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("invalid destination path %q", dest)
		}
		if strings.HasPrefix(seg, ".") {
			return nil, fmt.Errorf("destination %q must not contain hidden dot-prefixed segments", dest)
		}
	}
	parentRel := path.Dir(cleanedDest)
	baseName := path.Base(cleanedDest)
	if baseName == "" || baseName == "." || baseName == ".." || strings.ContainsAny(baseName, "/\\") {
		return nil, fmt.Errorf("invalid destination filename in %q", dest)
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
	for _, seg := range strings.Split(filepath.ToSlash(relSrc), "/") {
		if strings.HasPrefix(seg, ".") {
			return nil, fmt.Errorf("source %q must not reference hidden dot-prefixed paths (such as .git or .env)", source)
		}
	}
	if srcStat.Size() > maxBytes {
		return nil, fmt.Errorf("workspace source %q (%d bytes) exceeds max_export_bytes (%d)", source, srcStat.Size(), maxBytes)
	}

	outboxGuard, err := security.NewPathGuard(outboxDir, nil)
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
	relParentDir := filepath.Dir(relDestCheck)

	if mkErr := os.MkdirAll(outboxGuard.Root(), 0o755); mkErr != nil {
		return nil, fmt.Errorf("ensure outbox root directory: %w", mkErr)
	}
	destRoot, err := os.OpenRoot(outboxGuard.Root())
	if err != nil {
		return nil, fmt.Errorf("open outbox root for %q: %w", dest, err)
	}
	defer func() { _ = destRoot.Close() }()

	overwritten := false
	if existing, statErr := destRoot.Lstat(relDestCheck); statErr == nil {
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
		return nil, fmt.Errorf("check outbox destination %q: %w", dest, statErr)
	}

	if relParentDir != "." && relParentDir != "" {
		if mkErr := destRoot.MkdirAll(relParentDir, 0o755); mkErr != nil {
			return nil, fmt.Errorf("create outbox destination directory for %q: %w", dest, mkErr)
		}
	}

	tmpFile, tmpRel, err := createRootTempFile(destRoot, relParentDir, ".export-asset-")
	if err != nil {
		return nil, fmt.Errorf("create temp file for %q: %w", dest, err)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = destRoot.Remove(tmpRel)
		}
	}()

	written, copyErr := io.Copy(tmpFile, io.LimitReader(srcFile, maxBytes+1))
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return nil, fmt.Errorf("copy workspace source %q: %w", source, copyErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close temp file: %w", closeErr)
	}
	if written > maxBytes {
		return nil, fmt.Errorf("workspace source %q exceeds max_export_bytes (%d)", source, maxBytes)
	}
	if chmodErr := destRoot.Chmod(tmpRel, 0o644); chmodErr != nil {
		return nil, fmt.Errorf("chmod exported asset: %w", chmodErr)
	}

	if existing, statErr := destRoot.Lstat(relDestCheck); statErr == nil {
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
		return nil, fmt.Errorf("re-check outbox destination %q: %w", dest, statErr)
	}

	if !overwrite {
		if linkErr := destRoot.Link(tmpRel, relDestCheck); linkErr != nil {
			if errors.Is(linkErr, os.ErrExist) {
				return nil, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", dest)
			}
			return nil, fmt.Errorf("finalize exported asset %q: %w", dest, linkErr)
		}
	} else {
		if renameErr := destRoot.Rename(tmpRel, relDestCheck); renameErr != nil {
			return nil, fmt.Errorf("finalize exported asset %q: %w", dest, renameErr)
		}
		renamed = true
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
		Alias:       security.WorkspaceAlias(project),
		BytesCopied: written,
		Overwritten: overwritten,
	}, nil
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

// SyncInbox triggers an administrator-configured internal HTTP POST endpoint (such as rclone rcd)
// to synchronize remote storage into the shared inbox directory immediately, or queries the status
// of an asynchronous sync job when opts.JobID is provided.
func SyncInbox(ctx context.Context, opts SyncInboxOptions) (*SyncInboxResult, error) {
	jobID, hasJobID, err := normalizeSyncJobID(opts.JobID)
	if err != nil {
		return nil, err
	}

	targetURL, err := resolveSyncTargetURL(opts, hasJobID)
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultSyncTimeout
	}
	if timeout > maxSyncTimeout {
		timeout = maxSyncTimeout
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload := strings.TrimSpace(opts.Payload)
	if payload == "" {
		payload = "{}"
	}
	if hasJobID {
		b, marshalErr := json.Marshal(map[string]any{"jobid": jobID})
		if marshalErr != nil {
			return nil, fmt.Errorf("marshal job status payload: %w", marshalErr)
		}
		payload = string(b)
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewBufferString(payload))
	if err != nil {
		return nil, fmt.Errorf("build sync request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	if user := strings.TrimSpace(opts.BasicAuthUser); user != "" {
		passEnv := strings.TrimSpace(opts.BasicAuthPassEnv)
		if passEnv == "" {
			return nil, errors.New("sync basic auth password_env is required when basic_auth_user is set")
		}
		pass := os.Getenv(passEnv)
		if pass == "" {
			return nil, fmt.Errorf("sync basic auth password env var %q is empty", passEnv)
		}
		req.SetBasicAuth(user, pass)
	} else if tokEnv := strings.TrimSpace(opts.BearerTokenEnv); tokEnv != "" {
		tok := strings.TrimSpace(os.Getenv(tokEnv))
		if tok == "" {
			return nil, fmt.Errorf("sync bearer token env var %q is empty", tokEnv)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	// Always enforce bounded timeout and disable redirects (even for caller-supplied clients)
	// so credentials are never forwarded to a redirected host.
	var client http.Client
	if opts.HTTPClient != nil {
		client = *opts.HTTPClient
	}
	client.Timeout = timeout
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("execute inbox sync request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxSyncRespBytes))
	if readErr != nil {
		return nil, fmt.Errorf("read inbox sync response: %w", readErr)
	}
	previewBytes := bodyBytes
	if len(previewBytes) > maxSyncRespPreview {
		previewBytes = previewBytes[:maxSyncRespPreview]
	}
	preview := strings.TrimSpace(string(previewBytes))
	durationMs := time.Since(start).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if detail := extractJSONErrorMessage(bodyBytes); detail != "" {
			return nil, fmt.Errorf("inbox sync failed with HTTP %d: %s", resp.StatusCode, detail)
		}
		return nil, fmt.Errorf("inbox sync failed with HTTP %d: %s", resp.StatusCode, preview)
	}

	res := &SyncInboxResult{
		StatusCode:      resp.StatusCode,
		DurationMs:      durationMs,
		ResponsePreview: preview,
	}

	if hasJobID {
		var parsed struct {
			Finished *bool    `json:"finished"`
			Success  *bool    `json:"success"`
			Error    string   `json:"error"`
			Duration *float64 `json:"duration"`
		}
		finished := false
		success := false
		res.JobID = jobID
		res.Finished = &finished
		res.Success = &success
		if len(bodyBytes) > 0 && json.Unmarshal(bodyBytes, &parsed) == nil {
			if parsed.Finished != nil {
				res.Finished = parsed.Finished
			}
			if parsed.Success != nil {
				res.Success = parsed.Success
			}
			res.Error = strings.TrimSpace(parsed.Error)
			if parsed.Duration != nil {
				sec := *parsed.Duration
				res.DurationSec = &sec
			}
		}
		return res, nil
	}

	if asyncJobID, ok := extractAsyncJobID(bodyBytes); ok {
		res.Async = true
		res.JobID = asyncJobID
	}

	return res, nil
}

func validateEndpointURL(rawURL, label string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, fmt.Errorf("assets inbox %s is not configured", label)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f {
			return nil, fmt.Errorf("%s contains invalid control or whitespace characters", label)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid %s", label)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%s must not contain embedded credentials; configure env-based auth instead", label)
	}
	if (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("invalid %s %q (must be http:// or https://)", label, u.Redacted())
	}
	return u, nil
}

func resolveSyncTargetURL(opts SyncInboxOptions, hasJobID bool) (string, error) {
	syncURL, err := validateEndpointURL(opts.URL, "sync_url")
	if err != nil {
		return "", err
	}
	if !hasJobID {
		return syncURL.String(), nil
	}

	if strings.TrimSpace(opts.StatusURL) != "" {
		statusURL, err := validateEndpointURL(opts.StatusURL, "sync_status_url")
		if err != nil {
			return "", err
		}
		return statusURL.String(), nil
	}

	cleanPath := strings.TrimRight(syncURL.Path, "/")
	for _, suffix := range []string{"/sync/copy", "/sync/sync"} {
		if strings.HasSuffix(cleanPath, suffix) {
			derived := *syncURL
			derived.Path = strings.TrimSuffix(cleanPath, suffix) + "/job/status"
			return derived.String(), nil
		}
	}

	return "", fmt.Errorf("assets.sync_status_url is not configured and cannot be derived from sync_url %q (expected path ending in /sync/copy or /sync/sync)", syncURL.Redacted())
}

func normalizeSyncJobID(raw any) (any, bool, error) {
	if raw == nil {
		return nil, false, nil
	}
	switch v := raw.(type) {
	case int:
		if v <= 0 {
			return nil, false, fmt.Errorf("invalid job_id %d: must be a positive integer", v)
		}
		return int64(v), true, nil
	case int64:
		if v <= 0 {
			return nil, false, fmt.Errorf("invalid job_id %d: must be a positive integer", v)
		}
		return v, true, nil
	case uint:
		if v == 0 {
			return nil, false, errors.New("invalid job_id 0: must be a positive integer")
		}
		if uint64(v) > math.MaxInt64 {
			return nil, false, fmt.Errorf("invalid job_id %d: exceeds maximum int64 value", v)
		}
		return int64(v), true, nil
	case uint64:
		if v == 0 {
			return nil, false, errors.New("invalid job_id 0: must be a positive integer")
		}
		if v > math.MaxInt64 {
			return nil, false, fmt.Errorf("invalid job_id %d: exceeds maximum int64 value", v)
		}
		return int64(v), true, nil
	case float64:
		if v <= 0 || float64(int64(v)) != v {
			return nil, false, fmt.Errorf("invalid job_id %v: must be a positive integer", v)
		}
		return int64(v), true, nil
	case json.Number:
		if n, err := v.Int64(); err == nil {
			if n <= 0 {
				return nil, false, fmt.Errorf("invalid job_id %d: must be a positive integer", n)
			}
			return n, true, nil
		}
		return normalizeStringJobID(v.String())
	case string:
		return normalizeStringJobID(v)
	default:
		return nil, false, fmt.Errorf("invalid job_id type %T", raw)
	}
}

func normalizeStringJobID(s string) (any, bool, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, false, nil
	}
	if len(trimmed) > 128 {
		return nil, false, errors.New("invalid job_id: exceeds maximum length of 128")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f || strings.ContainsRune("/\\?#&=", rune(c)) {
			return nil, false, fmt.Errorf("invalid job_id %q: contains disallowed characters", trimmed)
		}
	}
	allDigits := true
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			allDigits = false
			break
		}
	}
	if allDigits {
		var n int64
		for i := 0; i < len(trimmed); i++ {
			digit := int64(trimmed[i] - '0')
			if n > (1<<63-1-digit)/10 {
				return trimmed, true, nil
			}
			n = n*10 + digit
		}
		if n <= 0 {
			return nil, false, errors.New("invalid job_id 0: must be a positive integer")
		}
		return n, true, nil
	}
	return trimmed, true, nil
}

func extractAsyncJobID(body []byte) (any, bool) {
	var obj map[string]any
	if len(body) == 0 || json.Unmarshal(body, &obj) != nil || obj == nil {
		return nil, false
	}
	raw, exists := obj["jobid"]
	if !exists || raw == nil {
		return nil, false
	}
	switch v := raw.(type) {
	case float64:
		if float64(int64(v)) == v {
			return int64(v), true
		}
		return v, true
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return nil, false
		}
		return trimmed, true
	default:
		return v, true
	}
}

func extractJSONErrorMessage(body []byte) string {
	var obj map[string]any
	if len(body) == 0 || json.Unmarshal(body, &obj) != nil || obj == nil {
		return ""
	}
	if errVal, ok := obj["error"].(string); ok {
		return strings.TrimSpace(errVal)
	}
	return ""
}

func hasHiddenPathSegment(raw string) bool {
	slashed := filepath.ToSlash(strings.TrimSpace(raw))
	for _, seg := range strings.Split(slashed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func isPartialSyncFile(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".partial")
}

func containsGitMetadataSegment(relPath string) bool {
	for _, seg := range strings.Split(filepath.ToSlash(relPath), "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

// createRootTempFile creates an exclusive temporary file inside an fd-pinned os.Root
// directory using cryptographically random naming so temp creation cannot escape root.
func createRootTempFile(root *os.Root, relDir, prefix string) (*os.File, string, error) {
	var rnd [8]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return nil, "", fmt.Errorf("generate temp filename: %w", err)
		}
		name := prefix + hex.EncodeToString(rnd[:])
		relPath := name
		if relDir != "" && relDir != "." {
			relPath = filepath.Join(relDir, name)
		}
		f, err := root.OpenFile(relPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				continue
			}
			return nil, "", err
		}
		return f, relPath, nil
	}
	return nil, "", errors.New("exhausted temporary filename attempts")
}
