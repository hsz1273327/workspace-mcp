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
	"strings"
	"syscall"
	"testing"
	"unicode/utf8"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestClassifyAndSummarizeAuditError(t *testing.T) {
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
			err:         fmt.Errorf(`required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w`, "git", exec.ErrNotFound),
			wantKind:    auditErrorInternal,
			wantSummary: "required host CLI tool not found in PATH",
		},
		{
			name:     "missing_host_cli_tool_text_result",
			toolName: "devcontainer_control",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `required tool "@devcontainers/cli" not found in PATH; install @devcontainers/cli on the host`}},
			},
			wantKind:    auditErrorInternal,
			wantSummary: "required host CLI tool not found in PATH",
		},
		{
			name:     "patch_context_mismatch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/mcp/audit.go: hunk 1 context mismatch at line 12: expected "secret=abc", found "other"`}},
			},
			wantKind:    auditErrorPatchContextMismatch,
			wantSummary: "apply_patch: hunk context mismatch",
		},
		{
			name:     "patch_source_payload_with_forbidden_does_not_spoof_authz",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/forbidden.go: hunk 1 context mismatch at line 9: expected "forbidden permission denied", found "ok"`}},
			},
			wantKind:    auditErrorPatchContextMismatch,
			wantSummary: "apply_patch: hunk context mismatch",
		},
		{
			name:     "patch_parse_error_unexpected_line_with_forbidden",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `unexpected line 4 in unified diff: "forbidden token"`}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: malformed unified diff",
		},
		{
			name:     "patch_parse_error_empty_patch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch cannot be empty"}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: empty patch",
		},
		{
			name:     "patch_parse_error_no_file_operations",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch contains no file operations"}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: no file operations",
		},
		{
			name:     "patch_parse_error_header_without_markers",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch contains file header without ---/+++ lines"}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: malformed file header",
		},
		{
			name:     "patch_parse_error_binary_patch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "binary patches are not supported by apply_patch"}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: binary patches unsupported",
		},
		{
			name:     "patch_parse_error_git_rename",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "git rename patches are not supported; use delete + create hunks instead"}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: git rename patches unsupported",
		},
		{
			name:     "patch_parse_error_relpath_spoofing_delete_mismatch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `delete mismatch.txt: hunk 1 line count mismatch (header -1 +1, body -0 +1)`}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: hunk line count mismatch",
		},
		{
			name:     "patch_parse_error_relpath_spoofing_hunk_prefix",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `foo: hunk 1 context mismatch.txt: hunk 2 line count mismatch (header -2 +2, body -1 +2)`}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: hunk line count mismatch",
		},
		{
			name:     "patch_parse_error_relpath_spoofing_unexpected_line",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `context mismatch.txt: unexpected line 4: "delete mismatch"`}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: malformed unified diff",
		},
		{
			name:     "patch_parse_error_relpath_spoofing_expected_quote",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `foo: expected "x.txt: hunk 1 line count mismatch (header -1 +1, body -0 +1)`}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: hunk line count mismatch",
		},
		{
			name:     "patch_context_mismatch_expected_payload_with_hunk_text",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/auth.go: hunk 1 context mismatch at line 9: expected "a: hunk 2 line count mismatch", found "b"`}},
			},
			wantKind:    auditErrorPatchContextMismatch,
			wantSummary: "apply_patch: hunk context mismatch",
		},
		{
			name:     "patch_parse_error_relpath_spoofing_context_mismatch_expected_quote",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `x: context mismatch at line 1: expected "y: hunk 1 line count mismatch (header -1 +1, body -0 +1)`}},
			},
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: hunk line count mismatch",
		},
		{
			name:     "patch_policy_blocked_git_metadata_with_spoofed_hunk_filename",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `patch target path "foo: hunk 1 context mismatch.txt/.git/config" rejected: safefs: access to .git metadata is denied`}},
			},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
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
			name:        "path_guard_escapes_workspace_root",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         errors.New(`path "../../etc/passwd" escapes workspace root`),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
		},
		{
			name:        "path_guard_project_not_in_allowed_projects",
			toolName:    "list_dir",
			status:      auditStatusError,
			err:         errors.New(`project "github.com/other/repo" is not in allowed_projects`),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
		},
		{
			name:        "assets_inbox_outside_repository",
			toolName:    "shared_assets",
			status:      auditStatusError,
			err:         errors.New(`destination "ws_repo_1/../escape.png" is outside repository "github.com/org/repo"`),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
		},
		{
			name:        "path_guard_must_specify_project",
			toolName:    "list_dir",
			status:      auditStatusError,
			err:         errors.New(`path must specify an allowed <host>/<owner>/<repo> project when allowed_projects is configured`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "path_guard_must_target_repository",
			toolName:    "read_file",
			status:      auditStatusError,
			err:         errors.New(`path "github.com/org" must target a <host>/<owner>/<repo> repository when allowed_projects is configured`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "workspace_resolve_work_dir_must_point_inside",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errors.New(`path "github.com/org" must point inside a repository (<host>/<owner>/<repo>)`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "git_workflow_background_only_supported_for",
			toolName:    "git_workflow",
			status:      auditStatusError,
			err:         errors.New(`git_workflow background=true is only supported for clone, fetch, pull, and push (got "status")`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "devcontainer_control_background_only_supported_for",
			toolName:    "devcontainer_control",
			status:      auditStatusError,
			err:         errors.New(`background=true is only supported for action "up" or "rebuild" (got "status")`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "forge_workflow_pr_create_nul_bytes",
			toolName:    "forge_workflow",
			status:      auditStatusError,
			err:         errors.New(`pr_create body cannot contain NUL bytes`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "forge_workflow_invalid_merge_method_is_invalid_input",
			toolName:    "forge_workflow",
			status:      auditStatusError,
			err:         errors.New(`invalid merge_method "fast-forward" (only 'merge' or 'squash' are supported; rebase is permanently unsupported)`),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "git_workflow_rebase_permanently_unsupported_is_policy_blocked",
			toolName:    "git_workflow",
			status:      auditStatusError,
			err:         errors.New(`git rebase is permanently unsupported in git_workflow; use merge or pull instead`),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by security policy",
		},
		{
			name:        "repo_locks_devcontainer_lifecycle_in_progress",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errors.New(`cannot execute command while a Dev Container lifecycle operation is in progress for "/workspaces/github.com/org/repo"`),
			wantKind:    auditErrorConflictBusy,
			wantSummary: "resource conflict or workspace busy",
		},
		{
			name:        "repo_locks_scoped_dispatch_active",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errors.New(`cannot execute command while a role-scoped subagent dispatch is active for "/workspaces/github.com/org/repo"`),
			wantKind:    auditErrorConflictBusy,
			wantSummary: "resource conflict or workspace busy",
		},
		{
			name:        "repo_locks_active_requests",
			toolName:    "git_workflow",
			status:      auditStatusError,
			err:         errors.New(`cannot start write operation while 2 read requests are active for "github.com/org/repo"`),
			wantKind:    auditErrorConflictBusy,
			wantSummary: "resource conflict or workspace busy",
		},
		{
			name:        "git_workflow_bg_write_in_progress",
			toolName:    "git_workflow",
			status:      auditStatusError,
			err:         errors.New(`another repository write operation is already in progress for "github.com/org/repo"`),
			wantKind:    auditErrorConflictBusy,
			wantSummary: "resource conflict or workspace busy",
		},
		{
			name:        "bg_queued_max_queued_tasks",
			toolName:    "start_bg",
			status:      auditStatusError,
			err:         errors.New(`maximum queued background tasks (32) reached`),
			wantKind:    auditErrorConflictBusy,
			wantSummary: "resource conflict or workspace busy",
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
			name:        "timeout_sec_negative_is_invalid_input",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errors.New("timeout_sec must be >= 0 (got -5)"),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "timeout_sec_exceeds_max_is_invalid_input",
			toolName:    "run_bash",
			status:      auditStatusError,
			err:         errors.New("timeout_sec exceeds maximum supported duration (3600s)"),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "devcontainer_forbidden_hook_is_policy_blocked",
			toolName:    "devcontainer_control",
			status:      auditStatusError,
			err:         errors.New("devcontainer.json initializeCommand is forbidden under workspace-mcp security policy"),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by security policy",
		},
		{
			name:        "netguard_forbidden_header_is_policy_blocked",
			toolName:    "custom_search",
			status:      auditStatusError,
			err:         errors.New("header value contains forbidden control character"),
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by security policy",
		},
		{
			name:     "pr_gate_blocked_omits_checkpoint_body",
			toolName: "forge_workflow",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `forge workflow PR gate blocked "pr_merge" for issue #236: unchecked: #4 [test] private customer billing secret`}},
			},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "forge workflow PR gate blocked",
		},
		{
			name:     "custom_api_json_envelope",
			toolName: "custom_search",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"error_code":"upstream_unreachable","error":"dial tcp 10.0.0.1:443: connection refused"}`}},
			},
			wantKind:    auditErrorUpstream,
			wantSummary: "errcode:upstream_unreachable",
		},
		{
			name:     "custom_api_json_envelope_message_field",
			toolName: "custom_search",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"message":"upstream timed out after 10s"}`}},
			},
			wantKind:    auditErrorTimeout,
			wantSummary: "operation timed out",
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
			name:        "pr_gate_checkpoint_text",
			tool:        "forge_workflow",
			status:      auditStatusError,
			raw:         `forge workflow PR gate blocked "pr_merge" for issue #236: unchecked: #4 [test] private-issue-checkpoint-body`,
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "forge workflow PR gate blocked",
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
			name:        "windows_and_spaced_posix_paths",
			tool:        "read_file",
			status:      auditStatusError,
			raw:         `open file "/workspaces/org/My File (final).md": open C:\Users\alice\secret\token.env: no such file or directory`,
			wantKind:    auditErrorNotFound,
			wantSummary: "target resource not found",
			leaked:      []string{"My File", "final", `C:\Users`, "token.env"},
		},
		{
			name:        "url_secrets_bearer_tokens_and_placeholder_collision",
			tool:        "custom_search",
			status:      auditStatusError,
			raw:         "upstream https://alice:my-pass@api.example.com/v1?custom_param=privateQuery99 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload REDACTED ghp_1234567890abcdef1234",
			wantKind:    auditErrorUpstream,
			wantSummary: "upstream service error",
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
			name:        "apply_patch_source_lines",
			tool:        "apply_patch",
			status:      auditStatusError,
			raw:         `internal/auth.go: hunk 2 context mismatch at line 42: expected "const apiKey = \"super-secret-value\"", found "const apiKey = \"other\""`,
			wantKind:    auditErrorPatchContextMismatch,
			wantSummary: "apply_patch: hunk context mismatch",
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
			name:     "custom_api_json_envelope",
			toolName: "custom_search",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"message":"upstream timed out after 10s (secret=xyz)"}`}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorTimeout,
			wantSummary: "operation timed out",
			forbidSub:   "secret=xyz",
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
			name:     "pr_gate_blocked_omits_checkpoint_body",
			toolName: "forge_workflow",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return nil, errors.New(`forge workflow PR gate blocked "pr_merge" for issue #236: unchecked: #4 [test] confidential-checkpoint-text`)
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "forge workflow PR gate blocked",
			forbidSub:   "confidential-checkpoint-text",
		},
		{
			name:     "apply_patch_parse_error_omits_source_line",
			toolName: "apply_patch",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `unexpected line 5 in unified diff: "privateCodeLine := 42"`}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: malformed unified diff",
			forbidSub:   "privateCodeLine",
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
			name:     "fallback_text_regexp_error_with_backtick_access_denied_not_spoofed",
			toolName: "search_code",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "invalid regex \"access denied(\": error parsing regexp: missing closing ): `access denied(`"}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
			forbidSub:   "access denied(",
		},
		{
			name:     "fallback_text_regexp_error_with_embedded_backtick_symlink_not_spoofed",
			toolName: "search_code",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "error parsing regexp: missing closing ): `symlink ` access denied(`"}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
			forbidSub:   "symlink",
		},
		{
			name:     "fallback_text_backtick_literal_does_not_spoof_policy_blocked",
			toolName: "custom_tool",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "invalid parameter `symlink access denied`"}},
				}, nil
			},
			wantStatus:  auditStatusError,
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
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
