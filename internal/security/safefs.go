package security

import (
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

// ErrFileTooLarge is returned by ReadFileInRoot when a file exceeds SafeOpenOptions.MaxBytes.
var ErrFileTooLarge = errors.New("file exceeds maximum allowed size")

// ErrDirEntryLimitExceeded is returned by ReadDirNamesInRoot when a directory exceeds maxEntries.
// Why: Typed sentinel lets callers distinguish entry-cap hits from non-directory ENOTDIR errors without fragile string matching.
var ErrDirEntryLimitExceeded = errors.New("directory exceeds maximum allowed entries")

// SafeOpenOptions configures security invariants enforced when opening or reading
// a repository-relative file through SafeRoot.
type SafeOpenOptions struct {
	// RejectSymlinks enforces component-pinned symlink-free resolution (including
	// symlinks targeting paths inside the root).
	RejectSymlinks bool
	// DenyGitMetadata blocks case-insensitive .git segments (across / and \, including
	// Windows trailing dot/space variants), forces RejectSymlinks & DenyHardlinks, and
	// verifies the opened fd is not os.SameFile with root/.git/config.
	DenyGitMetadata bool
	// RegularOnly verifies via fstat that the opened fd is a regular file (rejecting
	// FIFOs, sockets, devices, and directories).
	RegularOnly bool
	// DenyHardlinks verifies via fstat on Unix that Stat_t.Nlink == 1.
	// Automatically enforced when DenyGitMetadata is true.
	DenyHardlinks bool
	// MaxBytes bounds ReadFileInRoot (<= 0 means unbounded). Exceeding MaxBytes returns
	// ErrFileTooLarge rather than silently truncating.
	MaxBytes int64
}

// NormalizePathSegment strips trailing Windows-ignored dots and spaces from a single
// path segment so reserved/skipped directory comparisons stay consistent across OSes.
// Why: Windows silently strips trailing dots and spaces from path components, allowing
// names like ".git." or ".workspace-mcp-review " to alias ".git" or ".workspace-mcp-review".
func NormalizePathSegment(seg string) string {
	return safefs.NormalizePathSegment(seg)
}

// HasGitMetadataSegment reports whether rel contains a .git path segment when split
// across both '/' and '\', matched case-insensitively and stripping trailing Windows
// dot/space ambiguities (such as ".GIT", ".git.", or ".git ").
func HasGitMetadataSegment(rel string) bool {
	return safefs.HasGitMetadataSegment(rel)
}

// ReadFileInRoot safely opens rel under root with opts and reads its contents.
// When opts.MaxBytes > 0 and the file exceeds MaxBytes, returns ErrFileTooLarge.
func ReadFileInRoot(root *SafeRoot, rel string, opts SafeOpenOptions) ([]byte, error) {
	f, err := OpenReadOnlyInRoot(root, rel, opts)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if opts.MaxBytes > 0 {
		info, statErr := f.Stat()
		if statErr != nil {
			return nil, statErr
		}
		if info.Size() > opts.MaxBytes {
			return nil, ErrFileTooLarge
		}
		//Why: Guard opts.MaxBytes == math.MaxInt64 so LimitReader never wraps to a negative limit.
		limit := opts.MaxBytes
		if limit < math.MaxInt64 {
			limit++
		}
		data, err := io.ReadAll(io.LimitReader(f, limit))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > opts.MaxBytes {
			return nil, ErrFileTooLarge
		}
		return data, nil
	}
	return io.ReadAll(f)
}

// ReadDirNamesInRoot safely lists directory entry names under root/relDir using
// component-pinned symlink-free directory opens (O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK
// on Unix; FILE_DIRECTORY_FILE|FILE_OPEN_REPARSE_POINT on Windows). When maxEntries > 0
// and the directory has more than maxEntries entries, it fails closed with an error.
func ReadDirNamesInRoot(root *SafeRoot, relDir string, denyGitMetadata bool, maxEntries int) ([]string, error) {
	f, err := openDirReadOnlyInRoot(root, relDir, denyGitMetadata)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if maxEntries > 0 {
		names, readErr := f.Readdirnames(maxEntries + 1)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, readErr
		}
		if len(names) > maxEntries {
			return nil, fmt.Errorf("safefs: directory %q %w (%d)", relDir, ErrDirEntryLimitExceeded, maxEntries)
		}
		return names, nil
	}
	return f.Readdirnames(-1)
}

// ReadRegularFileBounded pins the parent directory via OpenSafeRoot and reads a single
// non-symlink regular file with O_NOFOLLOW|O_NONBLOCK and a strict byte cap so untrusted
// metadata files (such as .git pointers, .git/commondir, or .git/config) cannot block
// on FIFOs, redirect via symlink races, or exhaust control-plane memory.
func ReadRegularFileBounded(filePath string, maxBytes int64) ([]byte, error) {
	clean := filepath.Clean(filePath)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("safefs: invalid file path %q", filePath)
	}
	root, err := OpenSafeRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return ReadFileInRoot(root, base, SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		MaxBytes:       maxBytes,
	})
}

// ParseSafeRelSegments validates a repository-relative path and returns its
// normalized path segments, rejecting control characters, absolute/drive paths,
// traversal segments, trailing Windows dot/space ambiguities, Windows ADS colons,
// backslashes on Unix, and (when denyGit is true) any .git metadata segment.
func mapSafeFSError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, safefs.ErrPathPolicyBlocked) {
		return fmt.Errorf("%w: %w", ErrPathPolicyBlocked, err)
	}
	if errors.Is(err, safefs.ErrPathInvalidInput) {
		return fmt.Errorf("%w: %w", ErrPathInvalidInput, err)
	}
	return err
}

func ParseSafeRelSegments(rel string, denyGit bool) ([]string, error) {
	segs, err := safefs.ParseSafeRelSegments(rel, denyGit)
	return segs, mapSafeFSError(err)
}

func parseSafeRelSegments(rel string, denyGit bool) ([]string, error) {
	segs, err := safefs.ParseSafeRelSegments(rel, denyGit)
	return segs, mapSafeFSError(err)
}

func parseSafeRelSegmentsForOS(rel string, denyGit bool, goos string) ([]string, error) {
	segs, err := safefs.ParseSafeRelSegmentsForOS(rel, denyGit, goos)
	return segs, mapSafeFSError(err)
}
