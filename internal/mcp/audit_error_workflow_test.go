package mcp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
)

func initTestGitRepoWithOrigin(t *testing.T, repoDir, originURL string) {
	t.Helper()
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	run := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init")
	run("remote", "add", "origin", originURL)
}

func TestWorkflowToolsEndToEndAuditErrorClassification(t *testing.T) {
	var logBuf lockedAuditBuffer
	deps := newTestDeps(t, true)
	deps.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))

	root := deps.Config.Workspace.Root
	repoDir := filepath.Join(root, "github.com", "acme", "audit-repo")
	initTestGitRepoWithOrigin(t, repoDir, "https://github.com/acme/audit-repo.git")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("hello\n"), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}

	// Install a fake gh binary in a temp dir prepended to PATH so forge_workflow
	// upstream CLI failures are deterministic and carry a sensitive token on stderr.
	fakeBin := t.TempDir()
	fakeGH := filepath.Join(fakeBin, "gh")
	if err := os.WriteFile(fakeGH, []byte("#!/bin/sh\necho 'ghp_SECRET_STDERR_TOKEN_999' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	deps.Config.Sideload.Subagent.Enabled = true
	deps.Config.Sideload.Subagent.Runtime = "direct"
	deps.Config.Sideload.Subagent.Binary = fakeGH
	deps.Config.Sideload.Subagent.ReviewEnabled = true
	deps.Config.Sideload.Subagent.DefaultTimeout = config.Duration{Duration: 15 * time.Second}
	deps.Config.Sideload.Subagent.MaxTimeout = config.Duration{Duration: 30 * time.Second}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
	subEng, err := subagent.NewEngine(deps.Config.Sideload.Subagent, root, outProc)
	if err != nil {
		t.Fatalf("subagent.NewEngine: %v", err)
	}
	deps.Subagent = subEng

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
					Role:                "developer",
					AllowSubagentReview: true,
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

	tests := []struct {
		name        string
		tool        string
		args        map[string]any
		wantKind    string
		wantSummary string
		forbidSub   string
	}{
		{
			name:        "forge_workflow_invalid_action",
			tool:        "forge_workflow",
			args:        map[string]any{"work_dir": alias, "action": "bogus_action"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "forge_workflow_pr_merge_rebase_policy_blocked",
			tool:        "forge_workflow",
			args:        map[string]any{"work_dir": alias, "action": "pr_merge", "pr_number": 1, "merge_method": "rebase"},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "errcode:policy_blocked",
		},
		{
			name:        "forge_workflow_upstream_cli_failure_no_secret_leak",
			tool:        "forge_workflow",
			args:        map[string]any{"work_dir": alias, "action": "issue_view", "issue_number": 1},
			wantKind:    auditErrorUpstream,
			wantSummary: "errcode:upstream_error",
			forbidSub:   "ghp_SECRET_STDERR_TOKEN_999",
		},
		{
			name:        "git_workflow_rebase_policy_blocked",
			tool:        "git_workflow",
			args:        map[string]any{"work_dir": alias, "action": "rebase"},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "errcode:policy_blocked",
		},
		{
			name:        "git_workflow_push_force_policy_blocked",
			tool:        "git_workflow",
			args:        map[string]any{"work_dir": alias, "action": "push", "force": true},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "errcode:policy_blocked",
		},
		{
			name:        "git_workflow_add_git_metadata_policy_blocked",
			tool:        "git_workflow",
			args:        map[string]any{"work_dir": alias, "action": "add", "paths": []string{".git/config"}},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "errcode:policy_blocked",
		},
		{
			name:        "git_workflow_invalid_action",
			tool:        "git_workflow",
			args:        map[string]any{"work_dir": alias, "action": "unknown_git_op"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "review_code_invalid_mode",
			tool:        "review_code",
			args:        map[string]any{"work_dir": alias, "mode": "bogus_mode"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "review_code_missing_project_and_work_dir",
			tool:        "review_code",
			args:        map[string]any{"mode": "diff"},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
		{
			name:        "run_bash_forbidden_gh_policy_blocked",
			tool:        "run_bash",
			args:        map[string]any{"work_dir": alias, "script": "gh pr list"},
			wantKind:    auditErrorPolicyBlocked,
			wantSummary: "errcode:policy_blocked",
		},
		{
			name:        "run_bash_empty_script_invalid_input",
			tool:        "run_bash",
			args:        map[string]any{"work_dir": alias, "script": "   "},
			wantKind:    auditErrorInvalidInput,
			wantSummary: "errcode:invalid_params",
		},
	}

	for _, tc := range tests {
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
				t.Fatalf("error_summary = %v, want %q (raw=%s)", rec["error_summary"], tc.wantSummary, raw)
			}
			if tc.forbidSub != "" && strings.Contains(raw, tc.forbidSub) {
				t.Fatalf("forbidden secret/stderr %q leaked in audit logs:\n%s", tc.forbidSub, raw)
			}
		})
	}
}

func TestMCPBridgeUpstreamIsErrorAuditClassification(t *testing.T) {
	downstream := newMockDownstreamMCP(t, []*sdkmcp.Tool{
		{
			Name:        "upstream_fail",
			Description: "Returns an upstream IsError tool result.",
			InputSchema: json.RawMessage(`{"type":"object"}`),
		},
	}, func(_ context.Context, _ *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		return &sdkmcp.CallToolResult{
			IsError: true,
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "SECRET_UPSTREAM_PAYLOAD=do-not-audit"}},
		}, nil
	})

	var logBuf lockedAuditBuffer
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "action_srv",
			URL:           downstream.URL,
			ToolPrefix:    "act",
			ExposeMode:    config.MCPExposeModeAction,
			Required:      true,
			ReadOnlyTools: []string{"upstream_fail"},
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
		{
			Name:          "tools_srv",
			URL:           downstream.URL,
			ToolPrefix:    "dir",
			ExposeMode:    config.MCPExposeModeDirect,
			Required:      true,
			ReadOnlyTools: []string{"upstream_fail"},
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
	}

	deps := newTestDepsBase(t, cfg, 4)
	deps.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))

	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		t.Fatalf("NewHTTPRuntime: %v", err)
	}
	t.Cleanup(func() { _ = rt.Close(context.Background()) })

	ts := httptest.NewServer(rt.Handler)
	defer ts.Close()

	ctx := context.Background()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-cli", Version: "1.0.0"}, nil)
	sess, err := cli.Connect(ctx, &sdkmcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("cli.Connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{name: "action_mode_upstream_is_error", tool: "act", args: map[string]any{"action": "upstream_fail"}},
		{name: "tools_mode_upstream_is_error", tool: "dir_upstream_fail", args: map[string]any{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logBuf.Reset()
			res, err := sess.CallTool(ctx, &sdkmcp.CallToolParams{
				Name:      tc.tool,
				Arguments: tc.args,
			})
			if err != nil || res == nil || !res.IsError {
				t.Fatalf("expected verbatim upstream IsError, got err=%v res=%+v", err, res)
			}
			if got := res.Content[0].(*sdkmcp.TextContent).Text; got != "SECRET_UPSTREAM_PAYLOAD=do-not-audit" {
				t.Fatalf("expected verbatim upstream error text, got %q", got)
			}
			raw := logBuf.String()
			rec := lastToolCallAuditRecord(t, raw)
			if rec["status"] != auditStatusError {
				t.Fatalf("status = %v, want %q", rec["status"], auditStatusError)
			}
			if rec["error_kind"] != auditErrorUpstream {
				t.Fatalf("error_kind = %v, want %q (raw=%s)", rec["error_kind"], auditErrorUpstream, raw)
			}
			if rec["error_summary"] != "errcode:upstream_error" {
				t.Fatalf("error_summary = %v, want errcode:upstream_error (raw=%s)", rec["error_summary"], raw)
			}
			if strings.Contains(raw, "SECRET_UPSTREAM_PAYLOAD") {
				t.Fatalf("upstream payload leaked into audit log:\n%s", raw)
			}
		})
	}
}
