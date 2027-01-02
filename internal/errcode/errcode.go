package errcode

import (
	"errors"
	"fmt"
)

// Code is a stable machine-readable error code exposed in MCP tool errors and
// background task terminal records.
type Code string

const (
	// Outbound / network errors.
	UpstreamUnreachable         Code = "upstream_unreachable"
	UpstreamTimeout             Code = "upstream_timeout"
	UpstreamError               Code = "upstream_error"
	ResponseTooLarge            Code = "response_too_large"
	RedirectBlocked             Code = "redirect_blocked"
	MissingSecretEnv            Code = "missing_secret_env"
	UnsupportedContentEncoding  Code = "unsupported_content_encoding"
	UpstreamDecompressionFailed Code = "upstream_decompression_failed"

	// Queue / lifecycle errors.
	ServerShuttingDown Code = "server_shutting_down"
	RepoBusy           Code = "repo_busy"
	QueueFull          Code = "queue_full"
	// Reserved: classified in MCP audit mapping; no active producer yet.
	QueueTimeout Code = "queue_timeout"
	ExecTimeout  Code = "exec_timeout"
	// Reserved: classified in MCP audit mapping; no active producer yet.
	TaskKilled Code = "task_killed"

	// Parameter / execution / publishing errors.
	InvalidParams        Code = "invalid_params"
	PolicyBlocked        Code = "policy_blocked"
	ExecFailed           Code = "exec_failed"
	IsolationUnavailable Code = "isolation_unavailable"
	InvalidArtifact      Code = "invalid_artifact"
	PublishConflict      Code = "publish_conflict"
)

// All returns every declared stable error code in canonical order so audit
// classifiers and wire-format tests can assert exhaustiveness.
func All() []Code {
	return []Code{
		UpstreamUnreachable,
		UpstreamTimeout,
		UpstreamError,
		ResponseTooLarge,
		RedirectBlocked,
		MissingSecretEnv,
		UnsupportedContentEncoding,
		UpstreamDecompressionFailed,
		ServerShuttingDown,
		RepoBusy,
		QueueFull,
		QueueTimeout,
		ExecTimeout,
		TaskKilled,
		InvalidParams,
		PolicyBlocked,
		ExecFailed,
		IsolationUnavailable,
		InvalidArtifact,
		PublishConflict,
	}
}

// Error pairs a stable Code with a sanitized user-facing message and optional
// underlying cause for Go errors.Is / errors.As inspection. Callers are
// responsible for ensuring Message contains only sanitized, secret-free text
// suitable for returning to clients.
type Error struct {
	Code    Code
	Message string
	Cause   error
}

// New constructs an Error with the given stable code and message.
func New(code Code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Newf constructs an Error with a formatted message.
func Newf(code Code, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Wrap constructs an Error carrying an underlying cause.
func Wrap(code Code, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Cause: cause}
}

// Error implements the error interface.
// Why: Never format e.Cause when Message is empty so raw internal cause text
// (paths, URLs, credentials, upstream output) cannot bypass sanitization.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return string(e.Code)
}

// Unwrap returns the wrapped cause for errors.Is / errors.As.
func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// CodeOf extracts the stable Code from err if it wraps an *Error.
// If an outer *Error carries an empty Code, continue unwrapping so a deeper
// coded *Error is still surfaced.
func CodeOf(err error) (Code, bool) {
	for cur := err; cur != nil; {
		var target *Error
		if !errors.As(cur, &target) || target == nil {
			return "", false
		}
		if target.Code != "" {
			return target.Code, true
		}
		cur = target.Unwrap()
	}
	return "", false
}
