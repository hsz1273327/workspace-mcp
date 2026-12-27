package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

type lockedAuditBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedAuditBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedAuditBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

func (b *lockedAuditBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func lastToolCallAuditRecord(t *testing.T, rawLogs string) map[string]any {
	t.Helper()
	var found map[string]any
	scanner := bufio.NewScanner(strings.NewReader(rawLogs))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			continue
		}
		if rec["msg"] == "mcp tool call" {
			found = rec
		}
	}
	if found == nil {
		t.Fatalf("no 'mcp tool call' audit log found in:\n%s", rawLogs)
	}
	return found
}

func TestApplyPatchEndToEndAuditErrorLogging(t *testing.T) {
	var logBuf lockedAuditBuffer
	deps := newTestDeps(t, true)
	deps.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))

	root := deps.Config.Workspace.Root
	repoDir := filepath.Join(root, "github.com", "acme", "audit-repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\nworld\n"), 0o644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "github.com", "acme", "not-a-dir"), []byte("plain file"), 0o644); err != nil {
		t.Fatalf("write not-a-dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "empty.txt"), nil, 0o644); err != nil {
		t.Fatalf("write empty.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "symlink"), []byte("plain file"), 0o644); err != nil {
		t.Fatalf("write symlink file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "access denied"), []byte("plain file"), 0o644); err != nil {
		t.Fatalf("write access denied file: %v", err)
	}

	previewSvc, err := preview.NewService(preview.Options{
		Store:         newMemPreviewStore(),
		PublicBaseURL: "https://mcp.example.com",
		SigningSecret: []byte("mcp-audit-e2e-preview-secret-32b"),
		MaxFileBytes:  1024 * 1024,
	})
	if err != nil {
		t.Fatalf("preview.NewService: %v", err)
	}
	deps.Config.Preview.RedisURL = "redis://127.0.0.1:6379/0"
	deps.Config.Preview.PublicURL = "https://mcp.example.com"
	deps.Preview = previewSvc

	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "oauth"
	deps.Config.Auth.OAuth = config.OAuthConfig{
		Provider:  "builtin",
		PublicURL: "https://mcp.example.com",
		Builtin: config.BuiltinOAuthConfig{
			AdminPasswordEnv:    "WORKSPACE_MCP_OAUTH_ADMIN_PASSWORD",
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			AccessTokenTTL:      config.Duration{Duration: time.Hour},
			RefreshTokenTTL:     config.Duration{Duration: 24 * time.Hour},
			Clients: map[string]config.BuiltinOAuthClientConfig{
				"dev-audit": makeTestClientCfg(testClientPolicy{
					Role: "developer",
				}),
			},
		},
	}

	builtinOAuth, err := security.NewBuiltinOAuthServer(security.BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Clients: []security.BuiltinOAuthClient{
			{ClientID: "dev-audit", ClientSecret: "sec-dev"},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	deps.Auth = builtinOAuth
	deps.OAuthServer = builtinOAuth

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	httpSrv := httptest.NewServer(handler)
	defer httpSrv.Close()

	sess, closeSess := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "dev-audit", "sec-dev"))
	defer closeSess()

	alias := security.WorkspaceAlias("github.com/acme/audit-repo")

	var tooManyFiles strings.Builder
	for i := 0; i < workspace.MaxPatchFiles+1; i++ {
		fmt.Fprintf(&tooManyFiles, "diff --git a/f%03d.txt b/f%03d.txt\nnew file mode 100644\n--- /dev/null\n+++ b/f%03d.txt\n@@ -0,0 +1,1 @@\n+x\n", i, i, i)
	}

	tests := []struct {
		name        string
		workDir     string
		patch       string
		wantKind    string
		wantSummary string
		forbidSub   string
	}{
		{
			name:        "crafted_git_metadata_path",
			workDir:     alias,
			patch:       "diff --git a/spoof-context-mismatch/.git/config b/spoof-context-mismatch/.git/config\nnew file mode 100644\n--- /dev/null\n+++ b/spoof-context-mismatch/.git/config\n@@ -0,0 +1,1 @@\n+secret_payload=1\n",
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "blocked by workspace path policy",
			forbidSub:   "secret_payload",
		},
		{
			name:        "exceeds_max_patch_files",
			workDir:     alias,
			patch:       tooManyFiles.String(),
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "non_directory_work_dir",
			workDir:     "github.com/acme/not-a-dir",
			patch:       "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+ok\n",
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "context_mismatch",
			workDir:     alias,
			patch:       "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n SECRET_STALE_LINE\n-world\n+ok\n",
			wantKind:    auditErrorPatchContextMismatch,
			wantSummary: "apply_patch: hunk context mismatch",
			forbidSub:   "SECRET_STALE_LINE",
		},
		{
			name:        "malformed_diff",
			workDir:     alias,
			patch:       "PRIVATE_RAW_DIFF_LINE\n",
			wantKind:    auditErrorPatchParse,
			wantSummary: "apply_patch: malformed unified diff",
			forbidSub:   "PRIVATE_RAW_DIFF_LINE",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			res, err := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
				Name: "apply_patch",
				Arguments: map[string]any{
					"work_dir": tc.workDir,
					"patch":    tc.patch,
					"dry_run":  true,
				},
			})
			if err == nil && (res == nil || !res.IsError) {
				t.Fatalf("expected apply_patch failure, got res=%+v err=%v", res, err)
			}
			raw := logBuf.String()
			rec := lastToolCallAuditRecord(t, raw)
			if rec["tool_name"] != "apply_patch" {
				t.Fatalf("tool_name = %v, want apply_patch", rec["tool_name"])
			}
			if rec["status"] != auditStatusError {
				t.Fatalf("status = %v, want %q", rec["status"], auditStatusError)
			}
			if rec["error_kind"] != tc.wantKind {
				t.Fatalf("error_kind = %v, want %q (raw=%s)", rec["error_kind"], tc.wantKind, raw)
			}
			if rec["error_summary"] != tc.wantSummary {
				t.Fatalf("error_summary = %v, want %q", rec["error_summary"], tc.wantSummary)
			}
			if tc.forbidSub != "" && strings.Contains(raw, tc.forbidSub) {
				t.Fatalf("forbidden payload %q leaked in audit logs:\n%s", tc.forbidSub, raw)
			}
		})
	}

	nonPatchTests := []struct {
		name        string
		tool        string
		args        map[string]any
		wantKind    string
		wantSummary string
	}{
		{
			name:        "read_media_missing_source_args",
			tool:        "read_media",
			args:        map[string]any{},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "create_preview_link_missing_source_args",
			tool:        "create_preview_link",
			args:        map[string]any{},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "create_preview_link_empty_file",
			tool:        "create_preview_link",
			args:        map[string]any{"path": alias + "/empty.txt"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "read_file_missing_file_preserves_os_err_not_exist",
			tool:        "read_file",
			args:        map[string]any{"path": alias + "/does-not-exist.txt"},
			wantKind:    auditErrorNotFound,
			wantSummary: "target file or directory not found",
		},
		{
			name:        "search_code_invalid_regex_spoof_access_denied",
			tool:        "search_code",
			args:        map[string]any{"dir": alias, "pattern": "access denied("},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "search_code_invalid_regex_spoof_symlink",
			tool:        "search_code",
			args:        map[string]any{"dir": alias, "pattern": "symlink("},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "search_code_invalid_regex_spoof_embedded_backtick",
			tool:        "search_code",
			args:        map[string]any{"dir": alias, "pattern": "access ` denied("},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name: "bg_task_invalid_regex_spoof_access_denied",
			tool: "bg_task",
			args: map[string]any{
				"action":  "read_log",
				"id":      "bg-nonexistent",
				"pattern": "access denied(",
			},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid regular expression",
		},
		{
			name:        "list_dir_enotdir_path_segment_symlink_not_spoofed",
			tool:        "list_dir",
			args:        map[string]any{"dir": alias + "/symlink/child"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
		{
			name:        "list_dir_enotdir_path_segment_access_denied_not_spoofed",
			tool:        "list_dir",
			args:        map[string]any{"dir": alias + "/access denied/child"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "invalid tool parameters",
		},
	}

	for _, tc := range nonPatchTests {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			res, err := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
				Name:      tc.tool,
				Arguments: tc.args,
			})
			if err == nil && (res == nil || !res.IsError) {
				t.Fatalf("expected %s failure, got res=%+v err=%v", tc.tool, res, err)
			}
			raw := logBuf.String()
			rec := lastToolCallAuditRecord(t, raw)
			if rec["tool_name"] != tc.tool {
				t.Fatalf("tool_name = %v, want %q", rec["tool_name"], tc.tool)
			}
			if rec["status"] != auditStatusError {
				t.Fatalf("status = %v, want %q", rec["status"], auditStatusError)
			}
			if rec["error_kind"] != tc.wantKind {
				t.Fatalf("error_kind = %v, want %q (raw=%s)", rec["error_kind"], tc.wantKind, raw)
			}
			if rec["error_summary"] != tc.wantSummary {
				t.Fatalf("error_summary = %v, want %q", rec["error_summary"], tc.wantSummary)
			}
		})
	}
}
