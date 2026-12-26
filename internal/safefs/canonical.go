package safefs

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// CanonicalDirRoot validates that path is an absolute, clean, existing directory
// and returns its symlink-resolved canonical path.
// Why: Lock keys and publish target comparisons must operate on one canonical
// representation so symlinked or non-clean paths cannot alias distinct locks.
func CanonicalDirRoot(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("safefs: directory root must not be empty")
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("safefs: directory root contains control character")
		}
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("safefs: directory root %q must be absolute", path)
	}
	if filepath.Clean(path) != path {
		return "", fmt.Errorf("safefs: directory root %q must be clean", path)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", fmt.Errorf("safefs: resolve directory root %q: %w", path, err)
	}
	resolved = filepath.Clean(resolved)
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("safefs: stat directory root %q: %w", resolved, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("safefs: path %q is not a directory", resolved)
	}
	return resolved, nil
}

// NormalizePathSegment strips trailing Windows-ignored dots and spaces from a
// single path segment so reserved directory comparisons stay consistent across OSes.
func NormalizePathSegment(seg string) string {
	return strings.TrimRight(seg, ". ")
}

// HasGitMetadataSegment reports whether rel contains a .git path segment across
// '/' or '\', matched case-insensitively and stripping trailing Windows dot/space.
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

// ParseSafeRelSegments validates a relative path and returns its normalized segments.
func ParseSafeRelSegments(rel string, denyGit bool) ([]string, error) {
	return ParseSafeRelSegmentsForOS(rel, denyGit, runtime.GOOS)
}

// ParseSafeRelSegmentsForOS validates a relative path using target OS rules.
func ParseSafeRelSegmentsForOS(rel string, denyGit bool, goos string) ([]string, error) {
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
		if goos == "windows" {
			if strings.ContainsRune(seg, ':') {
				return nil, fmt.Errorf("safefs: colon is not permitted in Windows path segment %q", seg)
			}
			if isWindowsReservedDeviceName(seg) {
				return nil, fmt.Errorf("safefs: reserved Windows device name in path segment %q", seg)
			}
		}
	}
	return segs, nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// isWindowsReservedDeviceName reports whether seg's stem before the first '.'
// (ignoring trailing spaces/dots) matches a reserved Windows DOS device name
// (CON, PRN, AUX, NUL, COM1-COM9, LPT1-LPT9).
func isWindowsReservedDeviceName(seg string) bool {
	base := seg
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	base = strings.ToUpper(strings.TrimRight(base, ". "))
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}
