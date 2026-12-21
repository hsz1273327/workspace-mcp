package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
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

func hasHiddenPathSegment(raw string) bool {
	slashed := filepath.ToSlash(strings.TrimSpace(raw))
	for _, seg := range strings.Split(slashed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		//Why: Normalize trailing Windows dots/spaces so hidden names like ".env." or ".git " are caught.
		if strings.HasPrefix(strings.TrimRight(seg, ". "), ".") {
			return true
		}
		if strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

// validateAssetRelPath validates a relative asset path or filename using
// security.ParseSafeRelSegments and additionally rejects NTFS Alternate Data Stream
// colons (':') and hidden dot-prefixed segments consistently across all OSes.
func validateAssetRelPath(rel string, denyGit bool) error {
	segs, err := security.ParseSafeRelSegments(rel, denyGit)
	if err != nil {
		return err
	}
	for _, seg := range segs {
		if strings.ContainsRune(seg, ':') {
			return fmt.Errorf("colon is not permitted in asset path segment %q", seg)
		}
		if strings.HasPrefix(seg, ".") {
			return fmt.Errorf("asset path %q must not reference hidden dot-prefixed segments", rel)
		}
	}
	return nil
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
