package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strings"
)

// Exported sentinel errors for apply_patch failure categories.
//
// Why: Returning typed sentinels lets audit and observability layers classify
// apply_patch failures via errors.Is without scraping raw error text, preventing
// adversarial filenames or diff payloads from spoofing error_kind.
var (
	// ErrPatchParse indicates a syntactically malformed or unsupported unified diff.
	ErrPatchParse = errors.New("patch parse error")
	// ErrPatchContextMismatch indicates a hunk failed to match target file contents or bounds.
	ErrPatchContextMismatch = errors.New("patch context mismatch")
	// ErrPatchPolicyBlocked indicates a patch target or work_dir violated workspace path policy.
	ErrPatchPolicyBlocked = errors.New("patch policy blocked")
	// ErrPatchInvalidInput indicates invalid apply_patch parameters or exceeded size/file limits.
	ErrPatchInvalidInput = errors.New("patch invalid input")
)

var patchQuotedLiteralRe = regexp.MustCompile(`"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'`)

type patchError struct {
	sentinel error
	msg      string
	cause    error
}

func (e *patchError) Error() string { return e.msg }

func (e *patchError) Unwrap() []error {
	if e.cause != nil {
		return []error{e.sentinel, e.cause}
	}
	return []error{e.sentinel}
}

func newPatchParseError(msg string) error {
	return &patchError{sentinel: ErrPatchParse, msg: msg}
}

func newPatchParseErrorf(format string, args ...any) error {
	return &patchError{sentinel: ErrPatchParse, msg: fmt.Sprintf(format, args...)}
}

func newPatchContextMismatchErrorf(format string, args ...any) error {
	return &patchError{sentinel: ErrPatchContextMismatch, msg: fmt.Sprintf(format, args...)}
}

func newPatchPolicyError(msg string, cause error) error {
	return &patchError{sentinel: ErrPatchPolicyBlocked, msg: msg, cause: cause}
}

func newPatchPolicyErrorf(format string, args ...any) error {
	return &patchError{sentinel: ErrPatchPolicyBlocked, msg: fmt.Sprintf(format, args...)}
}

func newPatchInvalidInputError(msg string) error {
	return &patchError{sentinel: ErrPatchInvalidInput, msg: msg}
}

func newPatchInvalidInputErrorf(format string, args ...any) error {
	return &patchError{sentinel: ErrPatchInvalidInput, msg: fmt.Sprintf(format, args...)}
}

// wrapPatchWorkDirResolveError preserves the exact resolve error text while tagging
// path-policy denials and input-validation failures with typed sentinels.
func wrapPatchWorkDirResolveError(workDir string, err error) error {
	msg := fmt.Sprintf("resolve work_dir %q: %v", workDir, err)
	//Why: Strip structural *fs.PathError/*os.LinkError path fields and quoted path
	// arguments before keyword scanning so caller-controlled paths like
	// "github.com/symlink" or unquoted "/.../symlink/child" cannot spoof policy_blocked.
	scrubbed := scrubPatchResolveErrorText(err)
	lower := strings.ToLower(scrubbed)
	for _, needle := range []string{
		"escapes workspace root",
		"not in allowed_projects",
		"reserved review worktree",
		"cannot be targeted directly",
		"symlink",
		"path traversal",
		"outside workspace",
		".git metadata",
		"hidden dot-prefixed",
	} {
		if strings.Contains(lower, needle) {
			return &patchError{sentinel: ErrPatchPolicyBlocked, msg: msg, cause: err}
		}
	}
	for _, needle := range []string{
		"must specify",
		"must target",
		"must point inside",
		"ambiguous workspace alias",
		"unknown workspace alias",
		"contains null byte",
	} {
		if strings.Contains(lower, needle) {
			return &patchError{sentinel: ErrPatchInvalidInput, msg: msg, cause: err}
		}
	}
	return fmt.Errorf("resolve work_dir %q: %w", workDir, err)
}

func scrubPatchResolveErrorText(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	var paths []string
	collectOSPathValues(err, &paths)
	sort.Slice(paths, func(i, j int) bool { return len(paths[i]) > len(paths[j]) })
	for _, p := range paths {
		s = strings.ReplaceAll(s, p, "")
	}
	return patchQuotedLiteralRe.ReplaceAllString(s, "")
}

func collectOSPathValues(err error, out *[]string) {
	if err == nil {
		return
	}
	switch e := err.(type) {
	case *fs.PathError:
		if e.Path != "" {
			*out = append(*out, e.Path)
		}
	case *os.LinkError:
		if e.Old != "" {
			*out = append(*out, e.Old)
		}
		if e.New != "" {
			*out = append(*out, e.New)
		}
	}
	if u, ok := err.(interface{ Unwrap() error }); ok {
		collectOSPathValues(u.Unwrap(), out)
	} else if u, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range u.Unwrap() {
			collectOSPathValues(child, out)
		}
	}
}
