package workspace

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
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
	maxReadImageBytes     = 5 * 1024 * 1024  // 5 MiB cap for MCP ImageContent reads
	defaultMaxImportBytes = 50 * 1024 * 1024 // 50 MiB default cap for import_asset
	defaultInboxDepth     = 2
	maxInboxDepth         = 5
	defaultInboxEntries   = 200
	maxInboxEntries       = 1000
	maxSyncRespPreview    = 4096
	defaultSyncTimeout    = 30 * time.Second
	maxSyncTimeout        = 2 * time.Minute
)

// ReadImageResult holds validated raster image bytes and metadata returned by ReadImage.
type ReadImageResult struct {
	Path      string `json:"path"`
	Project   string `json:"project,omitempty"`
	Alias     string `json:"alias,omitempty"`
	MIMEType  string `json:"mime_type"`
	SizeBytes int64  `json:"size_bytes"`
	Data      []byte `json:"-"`
}

// InboxEntry describes a single file or directory inside the shared read-only asset inbox.
type InboxEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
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

// SyncInboxOptions configures an administrator-defined internal HTTP POST sync trigger
// (for example, an rclone rcd sidecar on the private Docker Compose network).
type SyncInboxOptions struct {
	URL              string
	Payload          string
	BasicAuthUser    string
	BasicAuthPassEnv string
	BearerTokenEnv   string
	Timeout          time.Duration
	HTTPClient       *http.Client
}

// SyncInboxResult reports the outcome of an on-demand inbox synchronization trigger.
type SyncInboxResult struct {
	StatusCode      int    `json:"status_code"`
	DurationMs      int64  `json:"duration_ms"`
	ResponsePreview string `json:"response_preview,omitempty"`
}

// ReadImage reads a bounded raster image file (PNG, JPEG, WebP, or GIF up to 5 MiB)
// inside the workspace boundary and verifies its MIME type from magic bytes.
func (s *Service) ReadImage(target string) (*ReadImageResult, error) {
	resolved, err := s.guard.Resolve(target)
	if err != nil {
		return nil, err
	}
	stat, err := os.Stat(resolved)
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

	f, err := os.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("open image %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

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

	mimeType := http.DetectContentType(data)
	switch mimeType {
	case "image/png", "image/jpeg", "image/webp", "image/gif":
	default:
		return nil, fmt.Errorf("file %q has unsupported media type %q (only PNG, JPEG, WebP, and GIF are allowed)", target, mimeType)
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
		target = trimmedSub
	}
	resolved, err := inboxGuard.ResolveDir(target)
	if err != nil {
		return nil, err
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
	srcResolved, err := inboxGuard.Resolve(trimmedSrc)
	if err != nil {
		return nil, fmt.Errorf("resolve inbox source %q: %w", source, err)
	}
	srcStat, err := os.Stat(srcResolved)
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
	// destination leaf is inspected directly via Lstat rather than dereferenced.
	destDir, err := s.guard.Resolve(parentRel)
	if err != nil {
		return nil, fmt.Errorf("resolve destination %q: %w", dest, err)
	}
	project := s.guard.ProjectID(destDir)
	if project == "" {
		return nil, fmt.Errorf("destination %q must target a file inside a <host>/<owner>/<repo> repository", dest)
	}
	destResolved := filepath.Join(destDir, baseName)

	overwritten := false
	if existing, statErr := os.Lstat(destResolved); statErr == nil {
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

	if mkErr := os.MkdirAll(destDir, 0o755); mkErr != nil {
		return nil, fmt.Errorf("create destination directory for %q: %w", dest, mkErr)
	}

	// Re-resolve the existing parent directory after MkdirAll so any symlink introduced
	// in parent components is detected before creating the temp file inside destDir.
	verifiedDir, err := s.guard.ResolveDir(parentRel)
	if err != nil {
		return nil, fmt.Errorf("re-verify destination directory for %q after mkdir: %w", dest, err)
	}
	if s.guard.ProjectID(verifiedDir) != project {
		return nil, fmt.Errorf("destination %q changed repository boundary", dest)
	}
	destDir = verifiedDir

	srcFile, err := os.Open(srcResolved)
	if err != nil {
		return nil, fmt.Errorf("open inbox source %q: %w", source, err)
	}
	defer func() { _ = srcFile.Close() }()

	tmpFile, err := os.CreateTemp(destDir, ".import-asset-*")
	if err != nil {
		return nil, fmt.Errorf("create temp file in %q: %w", destDir, err)
	}
	tmpPath := tmpFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpPath)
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
	if chmodErr := os.Chmod(tmpPath, 0o644); chmodErr != nil {
		return nil, fmt.Errorf("chmod imported asset: %w", chmodErr)
	}

	// Re-verify destination parent directory and leaf immediately before finalizing
	// to mitigate TOCTOU symlink-swap escapes outside the workspace boundary.
	finalDir, err := s.guard.ResolveDir(parentRel)
	if err != nil {
		return nil, fmt.Errorf("re-verify destination directory for %q before finalize: %w", dest, err)
	}
	if finalDir != destDir || s.guard.ProjectID(finalDir) != project {
		return nil, fmt.Errorf("destination %q changed during import; aborting finalize", dest)
	}
	finalDest := filepath.Join(finalDir, baseName)
	if existing, statErr := os.Lstat(finalDest); statErr == nil {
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
		// Use os.Link for kernel-atomic creation without clobbering an existing file
		// (tmpPath is in the same directory/filesystem as finalDest).
		if linkErr := os.Link(tmpPath, finalDest); linkErr != nil {
			if errors.Is(linkErr, os.ErrExist) {
				return nil, fmt.Errorf("destination %q already exists (set overwrite=true to replace)", dest)
			}
			return nil, fmt.Errorf("finalize imported asset %q: %w", dest, linkErr)
		}
		// Keep renamed=false so the deferred os.Remove(tmpPath) removes the temporary hardlink.
	} else {
		if renameErr := os.Rename(tmpPath, finalDest); renameErr != nil {
			return nil, fmt.Errorf("finalize imported asset %q: %w", dest, renameErr)
		}
		renamed = true
	}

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

// SyncInbox triggers an administrator-configured internal HTTP POST endpoint (such as rclone rcd)
// to synchronize remote storage into the shared inbox directory immediately.
func SyncInbox(ctx context.Context, opts SyncInboxOptions) (*SyncInboxResult, error) {
	rawURL := strings.TrimSpace(opts.URL)
	if rawURL == "" {
		return nil, errors.New("assets inbox sync_url is not configured")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("invalid sync_url")
	}
	if u.User != nil {
		return nil, errors.New("sync_url must not contain embedded credentials; configure env-based auth instead")
	}
	if (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return nil, fmt.Errorf("invalid sync_url %q (must be http:// or https://)", u.Redacted())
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
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, rawURL, bytes.NewBufferString(payload))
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

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxSyncRespPreview))
	preview := strings.TrimSpace(string(bodyBytes))
	durationMs := time.Since(start).Milliseconds()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("inbox sync failed with HTTP %d: %s", resp.StatusCode, preview)
	}

	return &SyncInboxResult{
		StatusCode:      resp.StatusCode,
		DurationMs:      durationMs,
		ResponsePreview: preview,
	}, nil
}

func isPartialSyncFile(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".partial")
}
