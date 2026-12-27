package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/customapi"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestClassifyAndSummarizeAuditError(t *testing.T) {
	badPattern := "access denied("
	_, regexpErr := regexp.Compile(badPattern) //nolint:staticcheck // SA1000: intentionally invalid regexp to verify structured *syntax.Error classification
	if regexpErr == nil {
		t.Fatal("expected invalid regexp compile error")
	}

	tests := []struct {
		name        string
		toolName    string
		status      string
		res         sdkmcp.Result
		err         error
		wantKind    string
		wantSummary string
	}{
		{
			name:        "denied_rbac_status",
			toolName:    "forge_workflow",
			status:      auditStatusDenied,
			err:         fmt.Errorf("%w: write action forge_workflow(action=secret-payload-xyz)", errAccessDenied),
			wantKind:    auditErrorAuthzDenied,
			wantSummary: "access denied by RBAC policy",
		},
		{
			name:        "errcode_invalid_params",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errcode.New(errcode.InvalidParams, "work_dir is required"),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "errcode_upstream_timeout",
			toolName:    "custom_search",
			status:      auditStatusError,
			err:         errcode.New(errcode.UpstreamTimeout, "upstream request timed out"),
			wantKind:    auditErrorTimeout,
			wantSummary: "errcode:upstream_timeout",
		},
		{
			name:        "errcode_repo_busy",
			toolName:    "start_bg",
			status:      auditStatusError,
			err:         errcode.New(errcode.RepoBusy, "another command or background task is active"),
			wantKind:    auditErrorConflictBusy,
			wantSummary: "errcode:repo_busy",
		},
		{
			name:        "errcode_redirect_blocked",
			toolName:    "custom_search",
			status:      auditStatusError,
			err:         errcode.New(errcode.RedirectBlocked, "redirect to private IP blocked"),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "errcode:redirect_blocked",
		},
		{
			name:        "errcode_missing_secret_env",
			toolName:    "custom_search",
			status:      auditStatusError,
			err:         errcode.New(errcode.MissingSecretEnv, "missing required secret env API_KEY"),
			wantKind:    auditErrorInternal,
			wantSummary: "errcode:missing_secret_env",
		},
		{
			name:        "errcode_takes_precedence_over_wrapped_os_not_exist",
			toolName:    "create_preview_link",
			status:      auditStatusError,
			err:         errcode.Wrap(errcode.ExecFailed, "publish failed", os.ErrNotExist),
			wantKind:    auditErrorInternal,
			wantSummary: "errcode:exec_failed",
		},
		{
			name:        "os_not_exist",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         os.ErrNotExist,
			wantKind:    auditErrorNotFound,
			wantSummary: "target file or directory not found",
		},
		{
			name:        "enotdir_path_error_ignores_spoofed_path",
			toolName:    "list_dir",
			status:      auditStatusError,
			err:         &os.PathError{Op: "open", Path: "/workspaces/repo/access denied/symlink", Err: syscall.ENOTDIR},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "os_permission_error_is_not_rbac_authz_denied",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         os.ErrPermission,
			wantKind:    auditErrorInternal,
			wantSummary: "os permission denied",
		},
		{
			name:        "syscall_eperm_path_error_is_not_rbac_authz_denied",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         &os.PathError{Op: "open", Path: "/workspaces/private/file.txt", Err: syscall.EPERM},
			wantKind:    auditErrorInternal,
			wantSummary: "os permission denied",
		},
		{
			name:        "missing_host_cli_tool_exec_err_not_found",
			toolName:    "git_workflow",
			status:      auditStatusError,
			err:         fmt.Errorf(`required tool %q not found in PATH; install it on the host: %w`, "git", exec.ErrNotFound),
			wantKind:    auditErrorInternal,
			wantSummary: "required host CLI tool not found in PATH",
		},
		{
			name:        "typed_security_path_policy_blocked_sentinel",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         fmt.Errorf("access denied fake text: %w", security.ErrPathPolicyBlocked),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
		},
		{
			name:        "typed_security_path_invalid_input_sentinel",
			toolName:    "list_dir",
			status:      auditStatusError,
			err:         fmt.Errorf("symlink fake text: %w", security.ErrPathInvalidInput),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "typed_regexp_syntax_error_ignores_spoofed_pattern",
			toolName:    "bg_task",
			status:      auditStatusError,
			err:         regexpErr,
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid regular expression",
		},
		{
			name:        "context_deadline_exceeded",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         context.DeadlineExceeded,
			wantKind:    auditErrorTimeout,
			wantSummary: "operation timed out (deadline exceeded)",
		},
		{
			name:        "typed_patch_parse_sentinel_ignores_spoofed_text",
			toolName:    "apply_patch",
			status:      auditStatusError,
			err:         fmt.Errorf(`x: context mismatch at line 1: expected "y: %w`, workspace.ErrPatchParse),
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: malformed unified diff",
		},
		{
			name:        "typed_patch_context_mismatch_sentinel",
			toolName:    "apply_patch",
			status:      auditStatusError,
			err:         fmt.Errorf(`line count mismatch.txt: %w`, workspace.ErrPatchContextMismatch),
			wantKind:    auditErrorPatchContextMismatch,
			wantSummary: "apply_patch: hunk context mismatch",
		},
		{
			name:        "typed_patch_policy_blocked_sentinel",
			toolName:    "apply_patch",
			status:      auditStatusError,
			err:         fmt.Errorf(`foo: hunk 1 context mismatch.txt: %w`, workspace.ErrPatchPolicyBlocked),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
		},
		{
			name:        "typed_patch_invalid_input_sentinel",
			toolName:    "apply_patch",
			status:      auditStatusError,
			err:         fmt.Errorf(`symlink escape.txt: %w`, workspace.ErrPatchInvalidInput),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:     "unstructured_json_error_code_in_call_result_fails_closed",
			toolName: "custom_search",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"error_code":"upstream_unreachable","error":"dial tcp 10.0.0.1:443: connection refused"}`}},
			},
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:     "unstructured_json_message_without_error_code_fails_closed",
			toolName: "custom_search",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"message":"upstream timed out after 10s"}`}},
			},
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:     "unstructured_missing_host_cli_tool_text_fails_closed",
			toolName: "devcontainer_control",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `required tool "@devcontainers/cli" not found in PATH`}},
			},
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:     "unstructured_patch_text_without_sentinel_fails_closed",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/mcp/audit.go: hunk 1 context mismatch at line 12: expected "secret=abc", found "other"`}},
			},
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:        "unstructured_path_guard_text_without_sentinel_fails_closed",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         errors.New(`path "../../etc/passwd" escapes workspace root`),
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:        "unstructured_access_denied_text_without_sentinel_fails_closed",
			toolName:    "git_workflow",
			status:      auditStatusError,
			err:         errors.New(`git rebase is permanently unsupported; access denied; symlink`),
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:     "non_patch_tool_not_labeled_as_patch_error",
			toolName: "run_bash",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "context mismatch while validating template"}},
			},
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
		{
			name:        "fallback_internal_error",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errors.New("unexpected internal panic recovered"),
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotKind, gotSummary := classifyAndSummarizeAuditError(tc.toolName, tc.status, tc.res, tc.err)
			if gotKind != tc.wantKind {
				t.Fatalf("error_kind = %q, want %q", gotKind, tc.wantKind)
			}
			if gotSummary != tc.wantSummary {
				t.Fatalf("error_summary = %q, want %q", gotSummary, tc.wantSummary)
			}
			if len(gotSummary) > maxAuditErrorSummaryBytes {
				t.Fatalf("error_summary exceeded %d bytes: len=%d (%q)", maxAuditErrorSummaryBytes, len(gotSummary), gotSummary)
			}
			if !utf8.ValidString(gotSummary) {
				t.Fatalf("error_summary is not valid UTF-8: %q", gotSummary)
			}
		})
	}
}

func TestAuditErrorSummaryNeverLeaksProducerPayloads(t *testing.T) {
	cases := []struct {
		name        string
		tool        string
		status      string
		raw         string
		wantKind    string
		wantSummary string
		leaked      []string
	}{
		{
			name:        "pr_gate_checkpoint_text_fails_closed",
			tool:        "forge_workflow",
			status:      auditStatusError,
			raw:         `forge workflow PR gate blocked "pr_merge" for issue #236: unchecked: #4 [test] private-issue-checkpoint-body`,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"private-issue-checkpoint-body", "#236"},
		},
		{
			name:        "rbac_write_action_unquoted_payload",
			tool:        "forge_workflow",
			status:      auditStatusDenied,
			raw:         `access denied: read-only client cannot execute write action forge_workflow(action=injected-secret-payload)`,
			wantKind:    auditErrorAuthzDenied,
			wantSummary: "access denied by RBAC policy",
			leaked:      []string{"injected-secret-payload"},
		},
		{
			name:        "review_git_colon_stderr",
			tool:        "review_code",
			status:      auditStatusError,
			raw:         `git diff failed: exit status 128: fatal: private-git-stderr-line`,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"private-git-stderr-line"},
		},
		{
			name:        "git_status_paren_stderr_and_single_quoted_path",
			tool:        "git_workflow",
			status:      auditStatusError,
			raw:         `git status failed: exit status 128 (fatal: detected dubious ownership in repository at '/workspaces/private-org/secret-repo')`,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"dubious ownership", "/workspaces/private-org", "secret-repo"},
		},
		{
			name:        "windows_and_spaced_posix_paths_fail_closed",
			tool:        "read_file",
			status:      auditStatusError,
			raw:         `open file "/workspaces/org/My File (final).md": open C:\Users\alice\secret\token.env: no such file or directory`,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"My File", "final", `C:\Users`, "token.env"},
		},
		{
			name:        "url_secrets_bearer_tokens_and_placeholder_collision_fail_closed",
			tool:        "custom_search",
			status:      auditStatusError,
			raw:         "upstream https://alice:my-pass@api.example.com/v1?custom_param=privateQuery99 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload REDACTED ghp_1234567890abcdef1234",
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"my-pass", "privateQuery99", "eyJhbGciOiJIUzI1NiJ9", "REDACTED", "ghp_1234567890"},
		},
		{
			name:        "devcontainer_combined_output",
			tool:        "devcontainer_control",
			status:      auditStatusError,
			raw:         `devcontainer up failed: exit status 1 (npm ERR! secret-build-output-123)`,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"secret-build-output-123"},
		},
		{
			name:        "apply_patch_source_lines_fail_closed",
			tool:        "apply_patch",
			status:      auditStatusError,
			raw:         `internal/auth.go: hunk 2 context mismatch at line 42: expected "const apiKey = \"super-secret-value\"", found "const apiKey = \"other\""`,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			leaked:      []string{"super-secret-value", "internal/auth.go"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: tc.raw}},
			}
			gotKind, summary := classifyAndSummarizeAuditError(tc.tool, tc.status, res, nil)
			if gotKind != tc.wantKind {
				t.Fatalf("error_kind = %q, want %q", gotKind, tc.wantKind)
			}
			if summary != tc.wantSummary {
				t.Fatalf("error_summary = %q, want %q", summary, tc.wantSummary)
			}
			for _, bad := range tc.leaked {
				if strings.Contains(summary, bad) {
					t.Fatalf("payload %q leaked into error_summary: %q", bad, summary)
				}
			}
		})
	}
}

func TestAuditMiddlewareErrorAndDeniedPaths(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	cfg := config.Default()
	mw := auditReceivingMiddleware(logger, nil, nil, cfg)

	tests := []struct {
		name        string
		toolName    string
		handler     sdkmcp.MethodHandler
		wantStatus  string
		wantKind    string
		wantSummary string
		forbidSub   string
	}{
		{
			name:     "rbac_denied_omits_raw_action",
			toolName: "forge_workflow",
			handler: func(ctx context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				markAuditDenied(ctx)
				return nil, fmt.Errorf("%w: write action forge_workflow(action=attacker-payload)", errAccessDenied)
			},
			wantStatus:  auditStatusDenied,
			wantKind:    auditErrorAuthzDenied,
			wantSummary: "access denied by RBAC policy",
			forbidSub:   "attacker-payload",
		},
		{
			name:     "eperm_os_error_not_authz_denied",
			toolName: "read_file",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return nil, &os.PathError{Op: "open", Path: "/workspaces/private/secret.env", Err: syscall.EPERM}
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInternal,
			wantSummary: "os permission denied",
			forbidSub:   "secret.env",
		},
		{
			name:     "missing_host_cli_tool",
			toolName: "git_workflow",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return nil, fmt.Errorf(`required tool %q not found in PATH: %w`, "git", exec.ErrNotFound)
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInternal,
			wantSummary: "required host CLI tool not found in PATH",
		},
		{
			name:     "apply_patch_recorded_typed_sentinel_overrides_spoofed_call_result",
			toolName: "apply_patch",
			handler: func(ctx context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				raw := `patch target path "foo: hunk 1 context mismatch.txt/.git/config" rejected: safefs: access to .git metadata is denied`
				recordAuditError(ctx, fmt.Errorf("%s: %w", raw, workspace.ErrPatchPolicyBlocked))
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: raw}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
			forbidSub:   "context mismatch.txt",
		},
		{
			name:     "unstructured_call_result_with_backticks_and_keywords_fails_closed",
			toolName: "search_code",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "error parsing regexp: missing closing ): `symlink ` access denied(`"}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInternal,
			wantSummary: "tool execution failed",
			forbidSub:   "symlink",
		},
		{
			name:     "recorded_errcode_overrides_spoofed_call_result",
			toolName: "search_code",
			handler: func(ctx context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				recordAuditError(ctx, errcode.New(errcode.InvalidParams, "invalid regex `symlink access denied(`"))
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "invalid regex `symlink access denied(`"}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
			forbidSub:   "symlink",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			buf.Reset()
			wrapped := mw(tc.handler)
			ctx := security.WithOAuthClientID(context.Background(), "client-audit-err")
			req := &sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw]{
				Params: &sdkmcp.CallToolParamsRaw{Name: tc.toolName},
			}
			_, _ = wrapped(ctx, "tools/call", req)

			var rec map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
				t.Fatalf("unmarshal audit log: %v (raw=%q)", err, buf.String())
			}
			if rec["status"] != tc.wantStatus {
				t.Fatalf("status = %v, want %q", rec["status"], tc.wantStatus)
			}
			if rec["error_kind"] != tc.wantKind {
				t.Fatalf("error_kind = %v, want %q", rec["error_kind"], tc.wantKind)
			}
			if rec["error_summary"] != tc.wantSummary {
				t.Fatalf("error_summary = %v, want %q", rec["error_summary"], tc.wantSummary)
			}
			if tc.forbidSub != "" && strings.Contains(buf.String(), tc.forbidSub) {
				t.Fatalf("forbidden payload %q leaked in audit log: %s", tc.forbidSub, buf.String())
			}
		})
	}
}

func TestCustomAPIToolHandlerRecordsTypedErrorDirectly(t *testing.T) {
	realMod, err := customapi.NewModule(customapi.Options{
		Tools: []config.CustomAPIToolConfig{
			{
				ToolName:         "inventory_api",
				URL:              "https://api.example.com",
				Timeout:          config.Duration{Duration: 5 * time.Second},
				MaxRequestBytes:  1024,
				MaxResponseBytes: 4096,
				MaxConcurrent:    2,
				Endpoints:        []config.CustomAPIEndpointConfig{{Name: "get_item", Path: "/items", Method: "GET"}},
			},
		},
	})
	if err != nil {
		t.Fatalf("customapi.NewModule: %v", err)
	}
	defer func() { _ = realMod.Close(context.Background()) }()

	mod := &customAPISideloadModule{mod: realMod}
	meta := realMod.Tools()[0]
	toolHandler := mod.makeToolHandler(meta)

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	cfg := config.Default()
	mw := auditReceivingMiddleware(logger, nil, nil, cfg)
	wrapped := mw(func(ctx context.Context, _ string, req sdkmcp.Request) (sdkmcp.Result, error) {
		r, ok := req.(*sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw])
		if !ok {
			return nil, errors.New("unexpected request type")
		}
		return toolHandler(ctx, &sdkmcp.CallToolRequest{
			Params: &sdkmcp.CallToolParamsRaw{
				Name:      r.Params.Name,
				Arguments: r.Params.Arguments,
			},
		})
	})

	// 1. Decode failure records errcode.InvalidParams without leaking unknown field name.
	t.Run("decode_invalid_params", func(t *testing.T) {
		buf.Reset()
		ctx := security.WithOAuthClientID(context.Background(), "client-custom-api")
		req := &sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw]{
			Params: &sdkmcp.CallToolParamsRaw{
				Name:      "inventory_api",
				Arguments: json.RawMessage(`{"unknown_field": true}`),
			},
		}
		_, _ = wrapped(ctx, "tools/call", req)
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("unmarshal audit log: %v (raw=%q)", err, buf.String())
		}
		if rec["status"] != auditStatusError || rec["error_kind"] != auditErrorInvalidInput || rec["error_summary"] != "errcode:invalid_params" {
			t.Fatalf("unexpected audit record: %+v", rec)
		}
		if strings.Contains(buf.String(), "unknown_field") {
			t.Fatalf("caller field name leaked in audit log: %s", buf.String())
		}
	})

	// 2. Invoke returning *errcode.Error (unknown endpoint -> invalid_params) records directly on ctx.
	t.Run("invoke_errcode_invalid_endpoint", func(t *testing.T) {
		buf.Reset()
		ctx := security.WithOAuthClientID(context.Background(), "client-custom-api")
		req := &sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw]{
			Params: &sdkmcp.CallToolParamsRaw{
				Name:      "inventory_api",
				Arguments: json.RawMessage(`{"endpoint":"no_such_secret_ep"}`),
			},
		}
		_, _ = wrapped(ctx, "tools/call", req)
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("unmarshal audit log: %v (raw=%q)", err, buf.String())
		}
		if rec["status"] != auditStatusError || rec["error_kind"] != auditErrorInvalidInput || rec["error_summary"] != "errcode:invalid_params" {
			t.Fatalf("unexpected audit record: %+v", rec)
		}
		if strings.Contains(buf.String(), "no_such_secret_ep") {
			t.Fatalf("caller endpoint leaked in audit log: %s", buf.String())
		}
	})

	// 3. Invoke returning non-errcode error (canceled context) records on ctx and fails closed to internal_error.
	t.Run("invoke_canceled_context_non_errcode", func(t *testing.T) {
		buf.Reset()
		ctx, cancel := context.WithCancel(security.WithOAuthClientID(context.Background(), "client-custom-api"))
		cancel()
		req := &sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw]{
			Params: &sdkmcp.CallToolParamsRaw{
				Name:      "inventory_api",
				Arguments: json.RawMessage(`{"endpoint":"get_item"}`),
			},
		}
		_, callErr := wrapped(ctx, "tools/call", req)
		if !errors.Is(callErr, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", callErr)
		}
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("unmarshal audit log: %v (raw=%q)", err, buf.String())
		}
		if rec["status"] != auditStatusError || rec["error_kind"] != auditErrorInternal || rec["error_summary"] != "tool execution failed" {
			t.Fatalf("unexpected audit record: %+v", rec)
		}
	})

	// 4. Invoke returning *errcode.Error after StopAccepting (server_shutting_down -> conflict_busy).
	t.Run("invoke_errcode_server_shutting_down", func(t *testing.T) {
		realMod.StopAccepting()
		buf.Reset()
		ctx := security.WithOAuthClientID(context.Background(), "client-custom-api")
		req := &sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw]{
			Params: &sdkmcp.CallToolParamsRaw{
				Name:      "inventory_api",
				Arguments: json.RawMessage(`{"endpoint":"get_item"}`),
			},
		}
		_, _ = wrapped(ctx, "tools/call", req)
		var rec map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
			t.Fatalf("unmarshal audit log: %v (raw=%q)", err, buf.String())
		}
		if rec["status"] != auditStatusError || rec["error_kind"] != auditErrorConflictBusy || rec["error_summary"] != "errcode:server_shutting_down" {
			t.Fatalf("unexpected audit record: %+v", rec)
		}
	})
}

func TestProducerSideTaggingCoversValidationErrors(t *testing.T) {
	if _, err := parseOptionalTimeoutSec("timeout_sec", -1); err == nil {
		t.Fatal("expected negative timeout error")
	} else if kind, summary := classifyAndSummarizeAuditError("run_bash", auditStatusError, nil, err); kind != auditErrorInvalidInput || summary != "errcode:invalid_params" {
		t.Fatalf("parseOptionalTimeoutSec = (%q, %q), want (invalid_input, errcode:invalid_params)", kind, summary)
	}

	if _, _, err := workspace.ValidateMediaBytes("empty.png", nil); err == nil {
		t.Fatal("expected empty media error")
	} else if kind, summary := classifyAndSummarizeAuditError("read_media", auditStatusError, nil, err); kind != auditErrorInvalidInput || summary != "errcode:invalid_params" {
		t.Fatalf("ValidateMediaBytes(empty) = (%q, %q), want (invalid_input, errcode:invalid_params)", kind, summary)
	}

	if _, _, err := workspace.ValidateMediaBytes("sample.txt", []byte("not-a-media-file")); err == nil {
		t.Fatal("expected unsupported media error")
	} else if kind, summary := classifyAndSummarizeAuditError("read_media", auditStatusError, nil, err); kind != auditErrorInvalidInput || summary != "errcode:invalid_params" {
		t.Fatalf("ValidateMediaBytes(unsupported) = (%q, %q), want (invalid_input, errcode:invalid_params)", kind, summary)
	}

	if _, err := workspace.ValidateImageBytes("empty.png", nil); err == nil {
		t.Fatal("expected empty image error")
	} else if kind, summary := classifyAndSummarizeAuditError("read_media", auditStatusError, nil, err); kind != auditErrorInvalidInput || summary != "errcode:invalid_params" {
		t.Fatalf("ValidateImageBytes(empty) = (%q, %q), want (invalid_input, errcode:invalid_params)", kind, summary)
	}

	if _, err := workspace.ValidateAudioBytes("empty.wav", nil); err == nil {
		t.Fatal("expected empty audio error")
	} else if kind, summary := classifyAndSummarizeAuditError("read_media", auditStatusError, nil, err); kind != auditErrorInvalidInput || summary != "errcode:invalid_params" {
		t.Fatalf("ValidateAudioBytes(empty) = (%q, %q), want (invalid_input, errcode:invalid_params)", kind, summary)
	}

	if _, err := security.ParseSafeRelSegments(".git/config", true); err == nil {
		t.Fatal("expected .git policy error")
	} else if kind, summary := classifyAndSummarizeAuditError("read_file", auditStatusError, nil, err); kind != auditErrorPolicyBlocked || summary != "blocked by workspace path policy" {
		t.Fatalf("ParseSafeRelSegments(.git/config) = (%q, %q), want (policy_blocked, blocked by workspace path policy)", kind, summary)
	}

	if _, err := security.ParseSafeRelSegments("../escape.txt", true); err == nil {
		t.Fatal("expected invalid segment error")
	} else if kind, summary := classifyAndSummarizeAuditError("read_file", auditStatusError, nil, err); kind != auditErrorInvalidInput || summary != "invalid tool parameters" {
		t.Fatalf("ParseSafeRelSegments(../escape.txt) = (%q, %q), want (invalid_input, invalid tool parameters)", kind, summary)
	}
}
