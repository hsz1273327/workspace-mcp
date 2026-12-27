package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"syscall"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

// Low-cardinality error_kind taxonomy for failed MCP tool calls.
// Kept aligned with #179 observability aggregation dimensions.
const (
	auditErrorInvalidInput         = "invalid_input"
	auditErrorAuthzDenied          = "authz_denied"
	auditErrorNotFound             = "not_found"
	auditErrorPatchParse           = "patch_parse_error"
	auditErrorPatchContextMismatch = "patch_context_mismatch"
	auditErrorPolicyBlocked        = "policy_blocked"
	auditErrorTimeout              = "timeout"
	auditErrorConflictBusy         = "conflict_busy"
	auditErrorUpstream             = "upstream_error"
	auditErrorInternal             = "internal_error"

	maxAuditErrorSummaryBytes = 160
)

var (
	auditDoubleQuotedLiteralRe      = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)
	auditSingleQuotedLiteralRe      = regexp.MustCompile(`'(?:\\.|[^'\\])*'`)
	auditBacktickLiteralRe          = regexp.MustCompile("`[^`]*`")
	auditRegexpErrorTailRe          = regexp.MustCompile(`(?i)(error\s+parsing\s+regexp\s*:).+$`)
	auditHTTPBodyTailRe             = regexp.MustCompile(`(?i)(HTTP\s+\d{3}\s*:\s*).+$`)
	auditCLIExitTailRe              = regexp.MustCompile(`(?i)(\(exit=?\s*-?\d+[^)]*\)\s*:\s*).+$`)
	auditExitColonTailRe            = regexp.MustCompile(`(?i)(\bexit\s+status\s+-?\d+\s*:\s*).+$`)
	auditParenOutputTailRe          = regexp.MustCompile(`(?i)(\b(?:exit\s+status\s+-?\d+|context\s+deadline\s+exceeded)\s*)\(.+$`)
	auditApplyPatchExpectedTailRe   = regexp.MustCompile(`(\b(?:context|delete)\s+mismatch\s+at\s+line\s+\d+):\s+expected\s+"(?:\\.|[^"\\])*",\s+found\s+"(?:\\.|[^"\\])*"$`)
	auditApplyPatchQuotedLineTailRe = regexp.MustCompile(`(\b(?:unexpected line|invalid hunk line)\s+\d+(?:\s+in\s+unified\s+diff)?):\s+".*$`)
	auditApplyPatchRelPathPrefixRe  = regexp.MustCompile(`^.+:\s+((?:hunk \d+|unexpected line \d+|invalid hunk|truncated hunk|unterminated hunk|malformed hunk|invalid old range|invalid new range|invalid start|invalid count)\b.*)$`)
)

// classifyAndSummarizeAuditError maps a failed or denied MCP tool call to a
// low-cardinality error_kind and a strictly static, allowlisted error_summary.
//
// Why: Deriving error_summary exclusively from static diagnostic templates and
// validated errcode.Code values—never from raw err.Error() or CallToolResult text—
// mathematically guarantees that secrets, env vars, file/patch contents, host paths,
// CLI stderr, issue bodies, or caller payloads cannot leak into stdout audit logs.
func classifyAndSummarizeAuditError(toolName, status string, res sdkmcp.Result, err error) (string, string) {
	code, rawText := extractAuditErrorDetails(res, err)
	//Why: Strip quoted payloads and subprocess/HTTP output tails before heuristic
	// classification so user-controlled text cannot spoof error_kind.
	scrubbed := scrubAuditTextForClassification(toolName, rawText, err)
	return classifyAuditError(toolName, status, code, err, scrubbed)
}

func extractAuditErrorDetails(res sdkmcp.Result, err error) (errcode.Code, string) {
	if err != nil {
		code, _ := errcode.CodeOf(err)
		return code, strings.TrimSpace(err.Error())
	}
	callRes, ok := res.(*sdkmcp.CallToolResult)
	if !ok || callRes == nil {
		return "", ""
	}
	for _, c := range callRes.Content {
		tc, ok := c.(*sdkmcp.TextContent)
		if !ok || tc == nil {
			continue
		}
		text := strings.TrimSpace(tc.Text)
		if text == "" {
			continue
		}
		//Why: Sideload/custom API errors may return a JSON envelope with "error_code"
		// and "error" or "message"; parse it for structured classification while never
		// echoing the raw payload into error_summary.
		var env struct {
			ErrorCode string `json:"error_code"`
			Error     string `json:"error"`
			Message   string `json:"message"`
		}
		if strings.HasPrefix(text, "{") && json.Unmarshal([]byte(text), &env) == nil {
			code := errcode.Code(strings.TrimSpace(env.ErrorCode))
			if msg := strings.TrimSpace(env.Error); msg != "" {
				return code, msg
			}
			if msg := strings.TrimSpace(env.Message); msg != "" {
				return code, msg
			}
			if code != "" {
				return code, string(code)
			}
		}
		return "", text
	}
	return "", ""
}

func classifyAuditError(toolName, status string, code errcode.Code, err error, scrubbedText string) (string, string) {
	//Why: Restrict authz_denied to RBAC/access denials rather than OS-level file permissions
	// (os.ErrPermission / syscall.EPERM) so chmod/EPERM failures are not misreported as RBAC denials.
	if status == auditStatusDenied || errors.Is(err, errAccessDenied) {
		return auditErrorAuthzDenied, "access denied by RBAC policy"
	}
	//Why: Honor explicit errcode.Code before wrapped OS/context sentinels so errors like
	// errcode.Wrap(ExecFailed, ..., os.ErrNotExist) preserve their structured category.
	if kind, summary, ok := classifyErrCode(code); ok {
		return kind, summary
	}
	//Why: Classify apply_patch via typed workspace sentinels before any text
	// heuristics so crafted filenames or diff payloads cannot spoof error_kind.
	if errors.Is(err, workspace.ErrPatchPolicyBlocked) {
		return auditErrorPolicyBlocked, "blocked by workspace path policy"
	}
	if errors.Is(err, workspace.ErrPatchContextMismatch) {
		return auditErrorPatchContextMismatch, "apply_patch: hunk context mismatch"
	}
	if errors.Is(err, workspace.ErrPatchParse) {
		return auditErrorPatchParse, "apply_patch: malformed unified diff"
	}
	if errors.Is(err, workspace.ErrPatchInvalidInput) {
		return auditErrorInvalidInput, "invalid tool parameters"
	}
	//Why: Go's regexp.Compile returns *syntax.Error embedding raw caller patterns
	// in backticks; classify structurally so any regex-accepting tool (search_code,
	// bg_task, etc.) always maps to invalid_input before text heuristics run.
	var synErr *syntax.Error
	if errors.As(err, &synErr) {
		return auditErrorInvalidInput, "invalid regular expression"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return auditErrorTimeout, "operation timed out (deadline exceeded)"
	}
	if errors.Is(err, os.ErrNotExist) {
		return auditErrorNotFound, "target file or directory not found"
	}
	if errors.Is(err, syscall.ENOTDIR) {
		return auditErrorInvalidInput, "invalid tool parameters"
	}
	if errors.Is(err, os.ErrPermission) {
		return auditErrorInternal, "os permission denied"
	}
	//Why: Missing host CLI binaries (git, gh, tea, @devcontainers/cli) wrap exec.ErrNotFound
	// and format "required tool %q not found in PATH"; classify explicitly before text heuristics.
	if errors.Is(err, exec.ErrNotFound) {
		return auditErrorInternal, "required host CLI tool not found in PATH"
	}

	lower := strings.ToLower(scrubbedText)
	//Why: Evaluate workspace path-policy rejections before apply_patch text
	// heuristics so crafted paths targeting .git metadata or escaping workspace
	// root can never be misclassified as patch parse or context errors.
	if containsAny(lower, "symlink", "path traversal", "outside workspace", "escapes workspace root", "not in allowed_projects", "outside repository", "reserved review worktree", "cannot be targeted directly", "hidden dot-prefixed", ".git metadata") {
		return auditErrorPolicyBlocked, "blocked by workspace path policy"
	}
	if toolName == "apply_patch" {
		if kind, summary, ok := classifyApplyPatchError(lower); ok {
			return kind, summary
		}
	}

	switch {
	case containsAny(lower, "not found in path"):
		return auditErrorInternal, "required host CLI tool not found in PATH"
	case containsAny(lower, "access denied", "unauthorized"):
		return auditErrorAuthzDenied, "access denied"
	case containsAny(lower, "pr gate blocked", "forge workflow pr gate"):
		return auditErrorPolicyBlocked, "forge workflow PR gate blocked"
	case containsAny(lower, "git commit policy"):
		return auditErrorPolicyBlocked, "blocked by git commit policy"
	case containsAny(lower, "git rebase is permanently unsupported", "git push --force is permanently unsupported", "blocked by policy", "disallowed", "not allowed", "redirect_blocked", "forbidden"):
		return auditErrorPolicyBlocked, "blocked by security policy"
	case containsAny(lower, "invalid ", "invalid_params", "error parsing regexp", "missing ", "is required", "are required", "requires ", "must be", "must specify", "must target", "must point inside", "is only supported for", "provide exactly one of", "preview file is empty", "cannot contain", "contains null byte", "ambiguous workspace alias", "cannot be empty", "exceeds maximum", "exceeding maximum", "is not a directory", "unmarshal", "unknown action", "unsupported action", "mutually exclusive", "bad request"):
		return auditErrorInvalidInput, "invalid tool parameters"
	case containsAny(lower, "deadline exceeded", "timed out", "timeout exceeded", "request timeout", "i/o timeout"):
		return auditErrorTimeout, "operation timed out"
	case containsAny(lower, "another command or background task is active", "in progress", "dispatch is active", "requests are active", "maximum concurrent synchronous tasks", "maximum queued background tasks", "shutting down", "repo_busy", "queue_full", "already exists", "conflict"):
		return auditErrorConflictBusy, "resource conflict or workspace busy"
	case containsAny(lower, "no such file or directory", "not found", "does not exist", "unknown task", "unknown project", "unknown workspace"):
		return auditErrorNotFound, "target resource not found"
	case containsAny(lower, "connection refused", "no such host", "upstream", "dial tcp"):
		return auditErrorUpstream, "upstream service error"
	default:
		return auditErrorInternal, "tool execution failed"
	}
}

func classifyApplyPatchError(lower string) (string, string, bool) {
	switch {
	case containsAny(lower, "context mismatch"):
		return auditErrorPatchContextMismatch, "apply_patch: hunk context mismatch", true
	case containsAny(lower, "delete mismatch"):
		return auditErrorPatchContextMismatch, "apply_patch: hunk delete mismatch", true
	case containsAny(lower, "beyond eof", "reached eof"):
		return auditErrorPatchContextMismatch, "apply_patch: hunk extends beyond EOF", true
	case containsAny(lower, "overlaps previous hunk"):
		return auditErrorPatchContextMismatch, "apply_patch: overlapping hunks", true
	case containsAny(lower, "does not remove all file contents"):
		return auditErrorPatchContextMismatch, "apply_patch: incomplete delete patch", true
	case containsAny(lower, "does not match"):
		return auditErrorPatchContextMismatch, "apply_patch: patch content mismatch", true
	case containsAny(lower, "patch cannot be empty", "empty patch"):
		return auditErrorPatchParse, "apply_patch: empty patch", true
	case containsAny(lower, "patch contains no file operations", "no file patches"):
		return auditErrorPatchParse, "apply_patch: no file operations", true
	case containsAny(lower, "binary patches are not supported"):
		return auditErrorPatchParse, "apply_patch: binary patches unsupported", true
	case containsAny(lower, "git rename patches are not supported", "mismatched paths"):
		return auditErrorPatchParse, "apply_patch: git rename patches unsupported", true
	case containsAny(lower, "line count mismatch"):
		return auditErrorPatchParse, "apply_patch: hunk line count mismatch", true
	case containsAny(lower, "truncated hunk"):
		return auditErrorPatchParse, "apply_patch: truncated hunk", true
	case containsAny(lower, "invalid hunk", "unterminated hunk", "malformed hunk", "invalid old range", "invalid new range", "invalid start", "invalid count"):
		return auditErrorPatchParse, "apply_patch: invalid hunk header or range", true
	case containsAny(lower, "expected +++ header", "patch contains file header without", "missing ---", "missing +++", "patch cannot have both"):
		return auditErrorPatchParse, "apply_patch: malformed file header", true
	case containsAny(lower, "unexpected line", "contains no hunks", "more than once", "unsupported patch operation", "invalid patch"):
		return auditErrorPatchParse, "apply_patch: malformed unified diff", true
	default:
		return "", "", false
	}
}

func classifyErrCode(code errcode.Code) (string, string, bool) {
	switch code {
	case "":
		return "", "", false
	case errcode.InvalidParams, errcode.InvalidArtifact:
		return auditErrorInvalidInput, "errcode:" + string(code), true
	case errcode.UpstreamTimeout, errcode.QueueTimeout, errcode.ExecTimeout:
		return auditErrorTimeout, "errcode:" + string(code), true
	case errcode.RepoBusy, errcode.QueueFull, errcode.PublishConflict, errcode.ServerShuttingDown, errcode.TaskKilled:
		return auditErrorConflictBusy, "errcode:" + string(code), true
	case errcode.RedirectBlocked, errcode.IsolationUnavailable:
		return auditErrorPolicyBlocked, "errcode:" + string(code), true
	case errcode.UpstreamUnreachable, errcode.ResponseTooLarge, errcode.UnsupportedContentEncoding, errcode.UpstreamDecompressionFailed:
		return auditErrorUpstream, "errcode:" + string(code), true
	case errcode.ExecFailed, errcode.MissingSecretEnv:
		//Why: missing_secret_env is a server-side credential/env configuration failure,
		// not an RBAC caller denial, so it must not pollute authz_denied metrics.
		return auditErrorInternal, "errcode:" + string(code), true
	default:
		//Why: Let unmapped future error codes fall through to text heuristics
		// instead of eagerly collapsing them into internal_error.
		return "", "", false
	}
}

func scrubAuditTextForClassification(toolName, raw string, err error) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = s[:idx]
	}
	//Why: Strip unquoted Path/Old/New values carried by *fs.PathError/*os.LinkError
	// before keyword scanning so path segments like "symlink" or "access denied"
	// cannot spoof policy_blocked or authz_denied.
	var errPaths []string
	collectAuditErrorPaths(err, &errPaths)
	sort.Slice(errPaths, func(i, j int) bool { return len(errPaths[i]) > len(errPaths[j]) })
	for _, p := range errPaths {
		s = strings.ReplaceAll(s, p, "")
	}
	if toolName == "apply_patch" {
		if idx := strings.Index(s, "after --- "); idx >= 0 {
			s = s[:idx+len("after --- ")]
		}
		//Why: Strip quoted diff/source payloads before removing the unquoted leading
		// "<relPath>: " prefix emitted by patch.go so neither source lines nor
		// adversarial filenames (e.g. "delete mismatch.txt") can spoof error_kind.
		s = auditApplyPatchExpectedTailRe.ReplaceAllString(s, "${1}")
		s = auditApplyPatchQuotedLineTailRe.ReplaceAllString(s, "${1}")
		if !strings.HasPrefix(s, "patch target path ") {
			s = auditApplyPatchRelPathPrefixRe.ReplaceAllString(s, "${1}")
		}
	}
	//Why: Strip regexp/syntax tails (which may include raw unescaped backticks from
	// caller patterns) and backtick-quoted literals before heuristic keyword scans.
	s = auditRegexpErrorTailRe.ReplaceAllString(s, "${1}")
	s = auditDoubleQuotedLiteralRe.ReplaceAllString(s, "")
	s = auditSingleQuotedLiteralRe.ReplaceAllString(s, "")
	s = auditBacktickLiteralRe.ReplaceAllString(s, "")
	s = auditHTTPBodyTailRe.ReplaceAllString(s, "${1}")
	s = auditCLIExitTailRe.ReplaceAllString(s, "${1}")
	s = auditExitColonTailRe.ReplaceAllString(s, "${1}")
	s = auditParenOutputTailRe.ReplaceAllString(s, "${1}")
	return s
}

func containsAny(s string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func collectAuditErrorPaths(err error, out *[]string) {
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
		collectAuditErrorPaths(u.Unwrap(), out)
	} else if u, ok := err.(interface{ Unwrap() []error }); ok {
		for _, child := range u.Unwrap() {
			collectAuditErrorPaths(child, out)
		}
	}
}
