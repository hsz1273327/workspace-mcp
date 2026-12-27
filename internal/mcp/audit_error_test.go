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
	gotPatch := sanitizeAuditErrorSummary(patchErr, redactor)
	if strings.Contains(gotPatch, "top-secret") || strings.Contains(gotPatch, "expected") {
		t.Fatalf("patch source snippet leaked into summary: %q", gotPatch)
	}
	if gotPatch != "internal/auth.go: hunk 2 context mismatch at line 42" {
		t.Fatalf("unexpected patch summary: %q", gotPatch)
	}

	// 1b. Patch parse errors strip raw quoted patch payload lines while preserving path/line diagnostics.
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{`internal/auth.go: unexpected line 5: "privateBusinessLogic(42)"`, "internal/auth.go: unexpected line 5"},
		{`internal/auth.go: invalid hunk line 10: "+internalSecret := \"xyz\""`, "internal/auth.go: invalid hunk line 10"},
		{`internal/auth.go: invalid hunk header "@@ bad private header @@"`, "internal/auth.go: invalid hunk header"},
	} {
		got := sanitizeAuditErrorSummary(tc.raw, redactor)
		if got != tc.want {
			t.Fatalf("sanitizeAuditErrorSummary(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// 2. Scrubs configured env secret, Bearer token, query secret, URL userinfo, KV secret, and token prefixes.
	secretErr := "failed https://alice:my-pass@api.example.com/v1?api_key=querySecret123 Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload token=kvSecret99 ghp_1234567890abcdef123456 env-secret-value-998877\nsecond line body"
	gotSecret := sanitizeAuditErrorSummary(secretErr, redactor)
	for _, leaked := range []string{"my-pass", "querySecret123", "eyJhbGciOiJIUzI1NiJ9", "kvSecret99", "ghp_1234567890", "env-secret-value-998877", "second line"} {
		if strings.Contains(gotSecret, leaked) {
			t.Fatalf("secret or second line %q leaked into summary: %q", leaked, gotSecret)
		}
	}

	// 3. UTF-8 safe truncation to <= maxAuditErrorSummaryBytes (160).
	longUTF8 := "错误详情：" + strings.Repeat("中文日志内容测试", 30)
	gotLong := sanitizeAuditErrorSummary(longUTF8, redactor)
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
