package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func TestClassifyAuditErrorKind(t *testing.T) {
	cases := []struct {
		name     string
		toolName string
		status   string
		res      sdkmcp.Result
		err      error
		wantKind string
	}{
		{
			name:     "rbac_denied_status",
			toolName: "run_bash",
			status:   auditStatusDenied,
			err:      errAccessDenied,
			wantKind: auditErrorAuthzDenied,
		},
		{
			name:     "patch_context_mismatch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/foo.go: hunk 1 context mismatch at line 12: expected "secret := 123", found "secret := 456"`}},
			},
			wantKind: auditErrorPatchContextMismatch,
		},
		{
			name:     "patch_delete_mismatch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/foo.go: hunk 1 delete mismatch at line 12: expected "old", found "cur"`}},
			},
			wantKind: auditErrorPatchContextMismatch,
		},
		{
			name:     "patch_parse_error_truncated_hunk",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "internal/foo.go: truncated hunk starting at line 10 (expected -5 +7, got -5 +6)"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_line_count_mismatch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "internal/foo.go: hunk 1 line count mismatch"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_expected_plus_header",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "expected +++ header after --- a/secret.go"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_mismatched_paths",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "mismatched paths in unified diff"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_both_dev_null",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch cannot have both /dev/null old and new paths"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_empty_patch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch cannot be empty"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_no_file_operations",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch contains no file operations"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_header_without_markers",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "patch contains file header without ---/+++ lines"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_binary_patch",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "binary patches are not supported by apply_patch"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "patch_parse_error_git_rename",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "git rename patches are not supported; use delete + create hunks instead"}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "non_patch_tool_not_labeled_as_patch_error",
			toolName: "run_bash",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "context mismatch while validating template"}},
			},
			wantKind: auditErrorInternal,
		},
		{
			name:     "errcode_missing_secret_env",
			toolName: "custom_search",
			status:   auditStatusError,
			err:      errcode.New(errcode.MissingSecretEnv, "missing required secret env API_KEY"),
			wantKind: auditErrorAuthzDenied,
		},
		{
			name:     "patch_source_payload_with_forbidden_does_not_spoof_authz",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `internal/forbidden.go: hunk 1 context mismatch at line 9: expected "forbidden permission denied", found "ok"`}},
			},
			wantKind: auditErrorPatchContextMismatch,
		},
		{
			name:     "patch_parse_payload_with_forbidden_does_not_spoof_authz",
			toolName: "apply_patch",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `unexpected line 4 in unified diff: "forbidden token"`}},
			},
			wantKind: auditErrorPatchParse,
		},
		{
			name:     "os_permission_error_is_not_rbac_authz_denied",
			toolName: "read_file",
			status:   auditStatusError,
			err:      os.ErrPermission,
			wantKind: auditErrorInternal,
		},
		{
			name:     "timeout_sec_negative_is_invalid_input",
			toolName: "run_bash",
			status:   auditStatusError,
			err:      errors.New("timeout_sec must be >= 0 (got -5)"),
			wantKind: auditErrorInvalidInput,
		},
		{
			name:     "timeout_sec_exceeds_max_is_invalid_input",
			toolName: "run_bash",
			status:   auditStatusError,
			err:      errors.New("timeout_sec exceeds maximum supported duration (3600s)"),
			wantKind: auditErrorInvalidInput,
		},
		{
			name:     "devcontainer_forbidden_hook_is_policy_blocked",
			toolName: "devcontainer_control",
			status:   auditStatusError,
			err:      errors.New("devcontainer.json initializeCommand is forbidden under workspace-mcp security policy"),
			wantKind: auditErrorPolicyBlocked,
		},
		{
			name:     "netguard_forbidden_header_is_policy_blocked",
			toolName: "custom_search",
			status:   auditStatusError,
			err:      errors.New("header value contains forbidden control character"),
			wantKind: auditErrorPolicyBlocked,
		},
		{
			name:     "errcode_takes_precedence_over_wrapped_os_not_exist",
			toolName: "create_preview_link",
			status:   auditStatusError,
			err:      errcode.Wrap(errcode.ExecFailed, "publish failed", os.ErrNotExist),
			wantKind: auditErrorInternal,
		},
		{
			name:     "pr_gate_blocked",
			toolName: "forge_workflow",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `forge workflow PR gate blocked "pr_create" for issue #236: unchecked: #4`}},
			},
			wantKind: auditErrorPolicyBlocked,
		},
		{
			name:     "not_found_os_error",
			toolName: "read_file",
			status:   auditStatusError,
			err:      os.ErrNotExist,
			wantKind: auditErrorNotFound,
		},
		{
			name:     "timeout_context_deadline",
			toolName: "run_bash",
			status:   auditStatusError,
			err:      context.DeadlineExceeded,
			wantKind: auditErrorTimeout,
		},
		{
			name:     "repo_busy_lock_conflict",
			toolName: "git_workflow",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "cannot run git write operation while another command or background task is active"}},
			},
			wantKind: auditErrorConflictBusy,
		},
		{
			name:     "custom_api_json_error_envelope_upstream_timeout",
			toolName: "custom_search",
			status:   auditStatusError,
			res: &sdkmcp.CallToolResult{
				IsError: true,
				Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"error_code":"upstream_timeout","message":"upstream timed out after 10s"}`}},
			},
			wantKind: auditErrorTimeout,
		},
		{
			name:     "errcode_invalid_params",
			toolName: "custom_search",
			status:   auditStatusError,
			err:      errcode.New(errcode.InvalidParams, "missing required field query"),
			wantKind: auditErrorInvalidInput,
		},
		{
			name:     "errcode_upstream_unreachable",
			toolName: "custom_search",
			status:   auditStatusError,
			err:      errcode.New(errcode.UpstreamUnreachable, "dial tcp 127.0.0.1:9999: connection refused"),
			wantKind: auditErrorUpstream,
		},
		{
			name:     "unknown_internal_error",
			toolName: "runtime_ops",
			status:   auditStatusError,
			err:      errors.New("unexpected nil pointer in collector"),
			wantKind: auditErrorInternal,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, summary := classifyAndSanitizeAuditError(tc.toolName, tc.status, tc.res, tc.err, nil)
			if kind != tc.wantKind {
				t.Fatalf("classifyAndSanitizeAuditError() kind = %q, want %q", kind, tc.wantKind)
			}
			if tc.name == "custom_api_json_error_envelope_upstream_timeout" && summary != "upstream timed out after 10s" {
				t.Fatalf("custom API envelope summary = %q, want %q", summary, "upstream timed out after 10s")
			}
		})
	}
}

func TestSanitizeAuditErrorSummaryRedactionAndBounds(t *testing.T) {
	t.Setenv("TEST_AUDIT_GH_TOKEN", "env-secret-value-998877")
	cfg := config.Default()
	cfg.Credentials.GitHub.TokenEnv = "TEST_AUDIT_GH_TOKEN"
	redactor := buildAuditRedactor(cfg)

	// 1. Patch context mismatch strips quoted source lines completely.
	patchErr := `internal/auth.go: hunk 2 context mismatch at line 42: expected "apiKey := \"top-secret\"", found "apiKey := \"other\""`
	gotPatch := sanitizeAuditErrorSummary("apply_patch", patchErr, redactor)
	if strings.Contains(gotPatch, "top-secret") || strings.Contains(gotPatch, "expected") {
		t.Fatalf("patch source snippet leaked into summary: %q", gotPatch)
	}
	if gotPatch != "internal/auth.go: hunk 2 context mismatch at line 42" {
		t.Fatalf("unexpected patch summary: %q", gotPatch)
	}

	// 1b. All apply_patch parse errors scrub quoted patch payloads while preserving path/line diagnostics.
	for _, tc := range []struct {
		raw    string
		secret string
	}{
		{`unexpected line 5 in unified diff: "privateBusinessLogic(42)"`, "privateBusinessLogic"},
		{`internal/auth.go: invalid hunk line 10: "+internalSecret := \"xyz\""`, "internalSecret"},
		{`internal/auth.go: invalid hunk header "@@ bad private header @@"`, "bad private header"},
		{`unterminated hunk header "@@ secretFn()"`, "secretFn"},
		{`malformed hunk range "@@ privateRange @@"`, "privateRange"},
		{`invalid old range in "@@ -badSecret +1 @@": strconv.Atoi: parsing "badSecret": invalid syntax`, "badSecret"},
		{`invalid new range in "@@ -1 +badSecret2 @@": strconv.Atoi: parsing "badSecret2": invalid syntax`, "badSecret2"},
		{`expected +++ header after --- a/private_secret_file.go`, "private_secret_file"},
	} {
		got := sanitizeAuditErrorSummary("apply_patch", tc.raw, redactor)
		if strings.Contains(got, tc.secret) {
			t.Fatalf("patch payload %q leaked into summary: %q", tc.secret, got)
		}
	}

	// 2. Scrubs configured env secret, Bearer token, query secret, URL userinfo, KV secret, and token prefixes.
	secretErr := "failed https://alice:my-pass@api.example.com/v1?api_key=querySecret123 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload token=kvSecret99 ghp_1234567890abcdef123456 env-secret-value-998877\nsecond line body"
	gotSecret := sanitizeAuditErrorSummary("run_bash", secretErr, redactor)
	for _, leaked := range []string{"my-pass", "querySecret123", "eyJhbGciOiJIUzI1NiJ9", "kvSecret99", "ghp_1234567890", "env-secret-value-998877", "second line"} {
		if strings.Contains(gotSecret, leaked) {
			t.Fatalf("secret or second line %q leaked into summary: %q", leaked, gotSecret)
		}
	}

	// 2b. Scrubs non-HTTP and uppercase scheme URL userinfo plus quoted JSON/single-quoted KV secrets.
	for _, tc := range []struct {
		raw    string
		leaked string
	}{
		{`remote url ssh://git:sshPass99@git.example.com/org/repo.git disallowed`, "sshPass99"},
		{`upstream HTTPS://Bob:UpperPass88@api.example.com/v1 failed`, "UpperPass88"},
		{`upstream returned {"access_token":"jsonSecret11","status":"err"}`, "jsonSecret11"},
		{`config error {'password':'singleQuoteSecret22'}`, "singleQuoteSecret22"},
	} {
		got := sanitizeAuditErrorSummary("git_workflow", tc.raw, redactor)
		if strings.Contains(got, tc.leaked) {
			t.Fatalf("secret %q leaked into summary: %q", tc.leaked, got)
		}
	}

	// 2c. Scrubs non-apply_patch payloads: arbitrary URL query params, quoted file paths,
	// upstream HTTP response bodies, and CLI exit output tails.
	for _, tc := range []struct {
		tool   string
		raw    string
		leaked string
	}{
		{"custom_search", `upstream request failed for https://api.example.com/search?custom_param=privateQuery99&foo=bar`, "privateQuery99"},
		{"shared_assets", `inbox sync failed with HTTP 502: {"detail":"internal-upstream-body-leak"}`, "internal-upstream-body-leak"},
		{"forge_workflow", `gh pr_list failed (exit 1): fatal: private stderr token-abc`, "private stderr"},
		{"read_file", `open file "/workspaces/private/secret-path.env": permission denied`, "secret-path.env"},
		{"forge_workflow", `issue #42 closed as duplicate, but posting comment failed (exit 1; do not retry close; re-run issue_comment if needed): private gh comment stderr`, "private gh comment stderr"},
		{"devcontainer_control", `devcontainer up failed: exit status 1 (npm ERR! secret-build-output-123)`, "secret-build-output-123"},
		{"devcontainer_control", `devcontainer rebuild failed: exit status 1 (docker build private-layer-456)`, "private-layer-456"},
		{"devcontainer_control", `devcontainer up timed out (image pull or container build may still be needed); call devcontainer_control with action="up" and background=true, then wait with wait_bg/poll_bg before running commands: context deadline exceeded (raw-container-log-789)`, "raw-container-log-789"},
		{"git_workflow", `git status failed: exit status 128 (fatal: detected dubious ownership in repository at '/workspaces/private-org/secret-repo')`, "dubious ownership"},
		{"git_workflow", `git status failed: exit status 128 (fatal: detected dubious ownership in repository at '/workspaces/private-org/secret-repo')`, "/workspaces/private-org"},
		{"read_file", `stat /workspaces/private-org/secret.env: no such file or directory`, "/workspaces/private-org"},
	} {
		got := sanitizeAuditErrorSummary(tc.tool, tc.raw, redactor)
		if strings.Contains(got, tc.leaked) {
			t.Fatalf("non-apply_patch payload %q leaked into summary: %q", tc.leaked, got)
		}
	}

	// 2d. Placeholder-collision secret (e.g. "REDACTED" / "REDA") must not reappear via regex placeholder.
	t.Setenv("TEST_AUDIT_COLLIDE_SECRET", "REDACTED")
	collideCfg := config.Default()
	collideCfg.Credentials.GitHub.TokenEnv = "TEST_AUDIT_COLLIDE_SECRET"
	collideRedactor := buildAuditRedactor(collideCfg)
	gotCollide := sanitizeAuditErrorSummary("run_bash", "failed Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload REDACTED", collideRedactor)
	if strings.Contains(gotCollide, "REDACTED") {
		t.Fatalf("placeholder-colliding secret leaked into summary: %q", gotCollide)
	}

	// 3. UTF-8 safe truncation to <= maxAuditErrorSummaryBytes (160).
	longUTF8 := "错误详情：" + strings.Repeat("中文日志内容测试", 30)
	gotLong := sanitizeAuditErrorSummary("run_bash", longUTF8, redactor)
	if len(gotLong) > maxAuditErrorSummaryBytes {
		t.Fatalf("summary exceeded %d bytes: len=%d", maxAuditErrorSummaryBytes, len(gotLong))
	}
	if !utf8.ValidString(gotLong) {
		t.Fatalf("truncated summary is not valid UTF-8: %q", gotLong)
	}
	if !strings.HasSuffix(gotLong, "...") {
		t.Fatalf("expected truncated summary to end with '...', got %q", gotLong)
	}
}

func TestAuditMiddlewareOmitsErrorFieldsOnOK(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	mw := auditReceivingMiddleware(logger, nil, nil, nil)

	handler := mw(func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
		return &sdkmcp.CallToolResult{}, nil
	})
	if _, err := handler(context.Background(), "tools/call", nil); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	var record map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &record); err != nil {
		t.Fatalf("unmarshal audit log: %v", err)
	}
	if record["status"] != auditStatusOK {
		t.Fatalf("status=%v, want ok", record["status"])
	}
	if _, exists := record["error_kind"]; exists {
		t.Fatalf("expected no error_kind on ok call, got %v", record["error_kind"])
	}
	if _, exists := record["error_summary"]; exists {
		t.Fatalf("expected no error_summary on ok call, got %v", record["error_summary"])
	}
}

func TestAuditMiddlewareErrorAndDeniedPaths(t *testing.T) {
	t.Setenv("TEST_AUDIT_MW_TOKEN", "mw-super-secret-token-778899")
	cfg := config.Default()
	cfg.Credentials.GitHub.TokenEnv = "TEST_AUDIT_MW_TOKEN"

	cases := []struct {
		name              string
		toolName          string
		handler           sdkmcp.MethodHandler
		wantStatus        string
		wantKind          string
		wantSummarySubstr string
		forbidSummary     string
	}{
		{
			name:     "rbac_denied",
			toolName: "run_bash",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return nil, errAccessDenied
			},
			wantStatus:        auditStatusDenied,
			wantKind:          auditErrorAuthzDenied,
			wantSummarySubstr: "access denied",
		},
		{
			name:     "custom_api_json_envelope",
			toolName: "custom_lookup",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `{"error_code":"upstream_timeout","message":"upstream timed out after 10s"}`}},
				}, nil
			},
			wantStatus:        auditStatusError,
			wantKind:          auditErrorTimeout,
			wantSummarySubstr: "upstream timed out after 10s",
		},
		{
			name:     "configured_secret_env_redacted",
			toolName: "forge_workflow",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return nil, errors.New("gh api failed with token mw-super-secret-token-778899")
			},
			wantStatus:        auditStatusError,
			wantKind:          auditErrorInternal,
			wantSummarySubstr: "[REDACTED]",
			forbidSummary:     "mw-super-secret-token-778899",
		},
		{
			name:     "apply_patch_parse_error_omits_source_line",
			toolName: "apply_patch",
			handler: func(_ context.Context, _ string, _ sdkmcp.Request) (sdkmcp.Result, error) {
				return &sdkmcp.CallToolResult{
					IsError: true,
					Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: `unexpected line 5 in unified diff: "privateCustomerKey()"`}},
				}, nil
			},
			wantStatus:        auditStatusError,
			wantKind:          auditErrorPatchParse,
			wantSummarySubstr: "unexpected line 5 in unified diff",
			forbidSummary:     "privateCustomerKey",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var logBuf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
			mw := auditReceivingMiddleware(logger, nil, nil, cfg)
			req := &sdkmcp.ServerRequest[*sdkmcp.CallToolParamsRaw]{
				Params: &sdkmcp.CallToolParamsRaw{Name: tc.toolName},
			}
			_, _ = mw(tc.handler)(context.Background(), "tools/call", req)

			var record map[string]any
			if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &record); err != nil {
				t.Fatalf("unmarshal audit log: %v", err)
			}
			if record["status"] != tc.wantStatus {
				t.Fatalf("status=%v, want %q", record["status"], tc.wantStatus)
			}
			if record["error_kind"] != tc.wantKind {
				t.Fatalf("error_kind=%v, want %q", record["error_kind"], tc.wantKind)
			}
			summary, _ := record["error_summary"].(string)
			if tc.wantSummarySubstr != "" && !strings.Contains(summary, tc.wantSummarySubstr) {
				t.Fatalf("error_summary=%q does not contain %q", summary, tc.wantSummarySubstr)
			}
			if tc.forbidSummary != "" && strings.Contains(summary, tc.forbidSummary) {
				t.Fatalf("error_summary=%q leaked forbidden %q", summary, tc.forbidSummary)
			}
		})
	}
}
