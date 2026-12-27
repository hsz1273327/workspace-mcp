package workspace

import (
	"errors"
	"fmt"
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
