package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
)

const (
	// Low-cardinality error_kind enum emitted on failed/denied "mcp tool call" audit logs
	// and aligned with future SQLite tool-call observability tables (#179).
	auditErrorAuthzDenied          = "authz_denied"
	auditErrorInvalidInput         = "invalid_input"
	auditErrorNotFound             = "not_found"
	auditErrorPatchParse           = "patch_parse_error"
	auditErrorPatchContextMismatch = "patch_context_mismatch"
	auditErrorPolicyBlocked        = "policy_blocked"
	auditErrorConflictBusy         = "conflict_busy"
	auditErrorTimeout              = "timeout"
	auditErrorUpstream             = "upstream_error"
	auditErrorInternal             = "internal_error"

	maxAuditErrorSummaryBytes = 160
	minAuditSecretValueBytes  = 4
)

var (
	auditAuthHeaderRe          = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)\S+`)
	auditBearerTokenRe         = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	auditURLQueryFragmentRe    = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://[^\s"'<>?#]+)[?#][^\s"'<>]+`)
	auditKVSecretRe            = regexp.MustCompile(`(?i)(["']?\b(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|client_secret|access_token|refresh_token|private_key|authorization)\b["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&}]+)`)
	auditTokenPrefixRe         = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr|github_pat|sk|pk|xoxb|xoxp|AIza)[A-Za-z0-9_-]{12,}\b`)
	auditURLUserinfoRe         = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@`)
	auditDoubleQuotedLiteralRe = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)
	auditSingleQuotedLiteralRe = regexp.MustCompile(`'(?:\\.|[^'\\])*'`)
	auditHTTPBodyTailRe        = regexp.MustCompile(`(?i)(HTTP\s+\d{3}\s*:\s*).+$`)
	auditCLIExitTailRe         = regexp.MustCompile(`(?i)(\(exit=?\s*-?\d+[^)]*\)\s*:\s*).+$`)
	auditParenOutputTailRe     = regexp.MustCompile(`(?i)(\b(?:exit\s+status\s+-?\d+|context\s+deadline\s+exceeded)\s*)\(.+$`)
	auditAbsPathRe             = regexp.MustCompile(`(^|[\s(:=])(/[^\s"'<>(),;]+/[^\s"'<>(),;]+)`)
)

func buildAuditRedactor(cfg *config.Config) *redact.Redactor {
	if cfg == nil {
		return nil
	}
	names := cfg.SecretEnvNames()
	if len(names) == 0 {
		return nil
	}
	vals := make([]string, 0, len(names))
	for _, name := range names {
		val := os.Getenv(name)
		//Why: Skip very short values (<4 bytes) so tiny test placeholders like "a" or "1"
		// do not corrupt ordinary diagnostic error messages.
		if len(val) >= minAuditSecretValueBytes {
			vals = append(vals, val)
		}
	}
	if len(vals) == 0 {
		return nil
	}
	return redact.New(vals...)
}

func classifyAndSanitizeAuditError(toolName, status string, res sdkmcp.Result, err error, redactor *redact.Redactor) (string, string) {
	code, rawText := extractAuditErrorDetails(res, err)
	//Why: Strip quoted payloads, paths, patch source lines, and CLI/HTTP output tails
	// before classification so user-controlled text cannot spoof error_kind.
	scrubbed := scrubAuditErrorPayloads(toolName, rawText)
	kind := classifyAuditErrorKind(toolName, status, code, err, scrubbed)
	summary := redactAndBoundAuditSummary(scrubbed, redactor)
	return kind, summary
}

func extractAuditErrorDetails(res sdkmcp.Result, err error) (errcode.Code, string) {
	if err != nil {
		code, _ := errcode.CodeOf(err)
		return code, err.Error()
	}
	callRes, ok := res.(*sdkmcp.CallToolResult)
	if !ok || callRes == nil || !callRes.IsError {
		return "", ""
	}
	for _, item := range callRes.Content {
		tc, ok := item.(*sdkmcp.TextContent)
		if !ok || tc == nil || strings.TrimSpace(tc.Text) == "" {
			continue
		}
		text := strings.TrimSpace(tc.Text)
		//Why: Custom HTTP sideload tools return a structured JSON error envelope
		// ({"error_code":"...","message":"..."}); unpacking it yields exact errcode
		// classification and a clean summary instead of raw JSON punctuation.
		if strings.HasPrefix(text, "{") {
			var env struct {
				ErrorCode string `json:"error_code"`
				Message   string `json:"message"`
				Error     string `json:"error"`
			}
			if json.Unmarshal([]byte(text), &env) == nil && (env.ErrorCode != "" || env.Message != "" || env.Error != "") {
				if env.Message != "" {
					return errcode.Code(env.ErrorCode), env.Message
				}
				if env.Error != "" {
					return errcode.Code(env.ErrorCode), env.Error
				}
				return errcode.Code(env.ErrorCode), env.ErrorCode
			}
		}
		return "", text
	}
	return "", ""
}

func classifyAuditErrorKind(toolName, status string, code errcode.Code, err error, scrubbedText string) string {
	//Why: Restrict authz_denied to RBAC/access denials rather than OS-level file permissions
	// (os.ErrPermission) so chmod-000 read_file failures are not misreported as RBAC denials.
	if status == auditStatusDenied || errors.Is(err, errAccessDenied) {
		return auditErrorAuthzDenied
	}
	//Why: Honor explicit errcode.Code before wrapped OS/context sentinels so errors like
	// errcode.Wrap(ExecFailed, ..., os.ErrNotExist) preserve their structured category.
	if kind, ok := classifyErrCode(code); ok {
		return kind
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return auditErrorTimeout
	}
	if errors.Is(err, os.ErrNotExist) {
		return auditErrorNotFound
	}

	lower := strings.ToLower(scrubbedText)
	switch {
	case toolName == "apply_patch" && containsAny(lower, "context mismatch", "delete mismatch", "does not match", "reached eof", "beyond eof", "overlaps previous hunk", "does not remove all file contents"):
		return auditErrorPatchContextMismatch
	case toolName == "apply_patch" && containsAny(lower, "patch cannot be empty", "patch contains no file operations", "patch contains file header without", "binary patches are not supported", "git rename patches are not supported", "unsupported patch operation", "contains no hunks", "more than once", "unexpected line", "unterminated hunk", "malformed hunk", "invalid old range", "invalid new range", "invalid start", "invalid count", "line count mismatch", "expected +++ header", "mismatched paths", "patch cannot have both", "invalid hunk", "truncated hunk", "invalid patch", "empty patch", "no file patches", "missing ---", "missing +++"):
		return auditErrorPatchParse
	case containsAny(lower, "access denied", "not permitted", "unauthorized"):
		return auditErrorAuthzDenied
	case containsAny(lower, "pr gate blocked", "forge workflow pr gate", "git commit policy", "permanently unsupported", "blocked by policy", "symlink", "path traversal", "outside workspace", "disallowed", "not allowed", "redirect_blocked", ".git metadata", "forbidden"):
		return auditErrorPolicyBlocked
	case containsAny(lower, "invalid ", "invalid_params", "missing ", "required", "must be", "cannot be empty", "exceeds maximum", "unmarshal", "unknown action", "unsupported action", "mutually exclusive", "bad request"):
		return auditErrorInvalidInput
	case containsAny(lower, "deadline exceeded", "timed out", "timeout exceeded", "request timeout", "i/o timeout"):
		return auditErrorTimeout
	case containsAny(lower, "another command or background task is active", "repo_busy", "queue_full", "already exists", "conflict"):
		return auditErrorConflictBusy
	case containsAny(lower, "no such file or directory", "not found", "does not exist", "unknown task", "unknown project", "unknown workspace"):
		return auditErrorNotFound
	case containsAny(lower, "connection refused", "no such host", "upstream", "dial tcp"):
		return auditErrorUpstream
	default:
		return auditErrorInternal
	}
}

func classifyErrCode(code errcode.Code) (string, bool) {
	switch code {
	case "":
		return "", false
	case errcode.MissingSecretEnv:
		return auditErrorAuthzDenied, true
	case errcode.InvalidParams, errcode.InvalidArtifact:
		return auditErrorInvalidInput, true
	case errcode.UpstreamTimeout, errcode.QueueTimeout, errcode.ExecTimeout:
		return auditErrorTimeout, true
	case errcode.RepoBusy, errcode.QueueFull, errcode.PublishConflict, errcode.ServerShuttingDown, errcode.TaskKilled:
		return auditErrorConflictBusy, true
	case errcode.RedirectBlocked, errcode.IsolationUnavailable:
		return auditErrorPolicyBlocked, true
	case errcode.UpstreamUnreachable, errcode.ResponseTooLarge, errcode.UnsupportedContentEncoding, errcode.UpstreamDecompressionFailed:
		return auditErrorUpstream, true
	case errcode.ExecFailed:
		return auditErrorInternal, true
	default:
		//Why: Let unmapped future error codes fall through to raw-text heuristics
		// instead of eagerly collapsing them into internal_error.
		return "", false
	}
}

func sanitizeAuditErrorSummary(toolName, raw string, redactor *redact.Redactor) string {
	return redactAndBoundAuditSummary(scrubAuditErrorPayloads(toolName, raw), redactor)
}

func scrubAuditErrorPayloads(toolName, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	//Why: Keep only the first logical line so multi-line patch bodies, stack traces,
	// or command output tails never spill into structured audit logs.
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	//Why: Strip quoted source lines from apply_patch context mismatch errors
	// (": expected ..., found ...") so private code or literal secrets in patched files
	// cannot leak into stdout audit logs while preserving path/hunk/line diagnostics.
	if idx := strings.Index(s, `: expected "`); idx >= 0 {
		s = s[:idx]
	}
	//Why: All apply_patch parser/matcher diagnostics that embed raw diff lines, hunk
	// headers, or source lines format them as Go %q double-quoted literals; scrubbing
	// every quoted literal structurally prevents patch payload leakage across all formats.
	if toolName == "apply_patch" {
		//Why: parseUnifiedDiff emits unquoted oldHeader text in "expected +++ header after --- %s",
		// so strip everything after "after --- " in addition to scrubbing Go %q quoted literals.
		if idx := strings.Index(s, "after --- "); idx >= 0 {
			s = s[:idx+len("after --- ")] + "[OMITTED]"
		}
	}
	//Why: Uniformly scrub quoted literals (Go %q paths, single-quoted paths, patch lines, JSON),
	// upstream HTTP response bodies, CLI/subprocess exit output tails, and absolute host paths
	// across all tools so arbitrary user/remote payloads cannot leak into stdout audit logs.
	s = auditDoubleQuotedLiteralRe.ReplaceAllString(s, "[OMITTED]")
	s = auditSingleQuotedLiteralRe.ReplaceAllString(s, "[OMITTED]")
	s = auditHTTPBodyTailRe.ReplaceAllString(s, "${1}[OMITTED]")
	s = auditCLIExitTailRe.ReplaceAllString(s, "${1}[OMITTED]")
	s = auditParenOutputTailRe.ReplaceAllString(s, "${1}([OMITTED])")
	s = auditAbsPathRe.ReplaceAllString(s, "${1}[PATH]")
	return s
}

func redactAndBoundAuditSummary(s string, redactor *redact.Redactor) string {
	if s == "" {
		return ""
	}
	if redactor != nil {
		s = redactor.ScrubString(s)
	}
	s = auditAuthHeaderRe.ReplaceAllString(s, "${1}"+redact.Placeholder)
	s = auditBearerTokenRe.ReplaceAllString(s, "${1} "+redact.Placeholder)
	s = auditURLUserinfoRe.ReplaceAllString(s, "${1}"+redact.Placeholder+"@")
	s = auditURLQueryFragmentRe.ReplaceAllString(s, "${1}?"+redact.Placeholder)
	s = auditKVSecretRe.ReplaceAllString(s, "${1}"+redact.Placeholder)
	s = auditTokenPrefixRe.ReplaceAllString(s, redact.Placeholder)
	//Why: Re-run configured secret redaction after regex placeholder insertion so a secret
	// colliding with "[REDACTED]" or "[OMITTED]" (e.g. "REDACTED" / "REDA") is replaced by
	// redactor's collision-safe fallback placeholder.
	if redactor != nil {
		s = redactor.ScrubString(s)
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	return truncateAuditUTF8(s, maxAuditErrorSummaryBytes)
}

func truncateAuditUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 3 {
		return s[:maxBytes]
	}
	limit := maxBytes - 3
	for limit > 0 && !utf8.RuneStart(s[limit]) {
		limit--
	}
	return s[:limit] + "..."
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}
