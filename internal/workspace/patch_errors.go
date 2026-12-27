package workspace

import (
	"errors"
	"fmt"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// Exported sentinel errors for apply_patch failure categories.
//
// Why: Returning typed sentinels lets audit and observability layers classify
// apply_patch failures via errors.Is on a strict allowlist without scraping raw
// error text, preventing adversarial filenames or diff payloads from spoofing error_kind.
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

// wrapPatchWorkDirResolveError maps structured PathGuard sentinels to
// apply_patch sentinels without scanning free-form error text.
func wrapPatchWorkDirResolveError(workDir string, err error) error {
	msg := fmt.Sprintf("resolve work_dir %q: %v", workDir, err)
	//Why: Strict sentinel allowlist—never inspect err.Error() text, so caller-controlled
	// path segments or unquoted PathError values cannot spoof ErrPatchPolicyBlocked.
	if errors.Is(err, security.ErrPathPolicyBlocked) {
		return &patchError{sentinel: ErrPatchPolicyBlocked, msg: msg, cause: err}
	}
	if errors.Is(err, security.ErrPathInvalidInput) {
		return &patchError{sentinel: ErrPatchInvalidInput, msg: msg, cause: err}
	}
	return fmt.Errorf("resolve work_dir %q: %w", workDir, err)
}
