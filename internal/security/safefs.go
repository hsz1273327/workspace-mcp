package security

import (
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrFileTooLarge is returned by ReadFileInRoot when a file exceeds SafeOpenOptions.MaxBytes.
var ErrFileTooLarge = errors.New("file exceeds maximum allowed size")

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
	return strings.TrimRight(seg, ". ")
}

// HasGitMetadataSegment reports whether rel contains a .git path segment when split
// across both '/' and '\', matched case-insensitively and stripping trailing Windows
// dot/space ambiguities (such as ".GIT", ".git.", or ".git ").
func HasGitMetadataSegment(rel string) bool {
	for _, seg := range strings.FieldsFunc(rel, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if strings.EqualFold(NormalizePathSegment(seg), ".git") {
			return true
		}
	}
	return false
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
func ParseSafeRelSegments(rel string, denyGit bool) ([]string, error) {
	return parseSafeRelSegmentsForOS(rel, denyGit, runtime.GOOS)
}

func parseSafeRelSegments(rel string, denyGit bool) ([]string, error) {
	return parseSafeRelSegmentsForOS(rel, denyGit, runtime.GOOS)
}

func parseSafeRelSegmentsForOS(rel string, denyGit bool, goos string) ([]string, error) {
	if rel == "" {
		return nil, fmt.Errorf("safefs: path must not be empty")
	}
	for _, r := range rel {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("safefs: path contains control character")
		}
	}
	if denyGit && HasGitMetadataSegment(rel) {
		return nil, fmt.Errorf("safefs: access to .git metadata is denied")
	}
	//Why: Never rewrite '\' to '/' on Unix because '\' is a valid filename byte on POSIX;
	// rejecting it outright prevents cross-platform path confusion and bypass attempts.
	if goos != "windows" && strings.ContainsRune(rel, '\\') {
		return nil, fmt.Errorf("safefs: backslash is not permitted in relative path %q", rel)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return nil, fmt.Errorf("safefs: path %q must be relative", rel)
	}
	if len(rel) >= 2 && isASCIIAlpha(rel[0]) && rel[1] == ':' {
		return nil, fmt.Errorf("safefs: path %q must not include drive prefix", rel)
	}
	var segs []string
	if goos == "windows" {
		segs = strings.Split(strings.ReplaceAll(rel, "\\", "/"), "/")
	} else {
		segs = strings.Split(rel, "/")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return nil, fmt.Errorf("safefs: invalid path segment %q in %q", seg, rel)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return nil, fmt.Errorf("safefs: ambiguous trailing dot or space in segment %q", seg)
		}
		//Why: On Windows, NTFS interprets ':' inside a path segment as an Alternate Data
		// Stream (ADS) specifier (e.g. ".git:stream", "file.txt:stream"), bypassing
		// segment-name checks such as DenyGitMetadata and regular-file semantics.
		if goos == "windows" && strings.ContainsRune(seg, ':') {
			return nil, fmt.Errorf("safefs: colon is not permitted in Windows path segment %q", seg)
		}
	}
	return segs, nil
}
