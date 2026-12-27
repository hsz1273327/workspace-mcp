package security

import (
	"errors"
	"fmt"
)

// Exported sentinel errors for PathGuard resolution failures.
//
// Why: Tagging path-policy denials and invalid-input failures structurally at
// the producer lets downstream layers (workspace, audit) classify via errors.Is
// on a strict allowlist instead of substring-scanning free-form error text.
var (
	ErrPathPolicyBlocked = errors.New("path policy blocked")
	ErrPathInvalidInput  = errors.New("path invalid input")
)

type taggedPathError struct {
	sentinel error
	msg      string
	cause    error
}

func (e *taggedPathError) Error() string { return e.msg }

func (e *taggedPathError) Unwrap() []error {
	if e.cause != nil {
		return []error{e.sentinel, e.cause}
	}
	return []error{e.sentinel}
}

func pathPolicyError(msg string) error {
	return &taggedPathError{sentinel: ErrPathPolicyBlocked, msg: msg}
}

func pathPolicyErrorf(format string, args ...any) error {
	return &taggedPathError{sentinel: ErrPathPolicyBlocked, msg: fmt.Sprintf(format, args...)}
}

func pathInvalidError(msg string) error {
	return &taggedPathError{sentinel: ErrPathInvalidInput, msg: msg}
}

func pathInvalidErrorf(format string, args ...any) error {
	return &taggedPathError{sentinel: ErrPathInvalidInput, msg: fmt.Sprintf(format, args...)}
}
