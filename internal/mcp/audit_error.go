package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"regexp/syntax"
	"strings"
	"syscall"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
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

// classifyAndSummarizeAuditError maps a failed or denied MCP tool call to a
// low-cardinality error_kind and a strictly static, allowlisted error_summary.
//
// Why: Strict structural allowlist—both error_kind and error_summary are derived
// exclusively from trusted typed signals (RBAC status, validated errcode.Code,
// typed sentinel errors via errors.Is/errors.As). Free-form err.Error() and
// CallToolResult text are NEVER parsed or substring-matched, mathematically
// preventing both payload leakage and caller-controlled spoofing via quotes,
// backticks, unquoted PathError paths, or subprocess/HTTP output.
func classifyAndSummarizeAuditError(_, status string, res sdkmcp.Result, err error) (string, string) {
	code := extractAuditErrorCode(res, err)
	return classifyAuditError(status, code, err)
}

func extractAuditErrorCode(res sdkmcp.Result, err error) errcode.Code {
	if err != nil {
		code, _ := errcode.CodeOf(err)
		return code
	}
	callRes, ok := res.(*sdkmcp.CallToolResult)
	if !ok || callRes == nil {
		return ""
	}
	for _, c := range callRes.Content {
		tc, ok := c.(*sdkmcp.TextContent)
		if !ok || tc == nil {
			continue
		}
		text := strings.TrimSpace(tc.Text)
		if !strings.HasPrefix(text, "{") {
			continue
		}
		//Why: Sideload/custom API errors return a JSON envelope with "error_code".
		// Only the structured code field is read; raw "error"/"message" text is ignored.
		var env struct {
			ErrorCode string `json:"error_code"`
		}
		if json.Unmarshal([]byte(text), &env) == nil {
			if code := errcode.Code(strings.TrimSpace(env.ErrorCode)); code != "" {
				return code
			}
		}
	}
	return ""
}

func classifyAuditError(status string, code errcode.Code, err error) (string, string) {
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
	if errors.Is(err, security.ErrPathPolicyBlocked) || errors.Is(err, workspace.ErrPatchPolicyBlocked) {
		return auditErrorPolicyBlocked, "blocked by workspace path policy"
	}
	if errors.Is(err, security.ErrPathInvalidInput) || errors.Is(err, workspace.ErrPatchInvalidInput) {
		return auditErrorInvalidInput, "invalid tool parameters"
	}
	if errors.Is(err, workspace.ErrPatchContextMismatch) {
		return auditErrorPatchContextMismatch, "apply_patch: hunk context mismatch"
	}
	if errors.Is(err, workspace.ErrPatchParse) {
		return auditErrorPatchParse, "apply_patch: malformed unified diff"
	}
	//Why: Go's regexp.Compile returns *syntax.Error embedding raw caller patterns
	// in backticks; classify structurally so any regex-accepting tool maps to invalid_input.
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
	if errors.Is(err, exec.ErrNotFound) {
		return auditErrorInternal, "required host CLI tool not found in PATH"
	}
	//Why: Fail closed—unclassified errors default to internal_error rather than
	// guessing error_kind from free-form text.
	return auditErrorInternal, "tool execution failed"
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
		return "", "", false
	}
}
