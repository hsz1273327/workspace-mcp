package mcp

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestApplyPatchMCPEndToEndAndRBAC(t *testing.T) {
	deps := newTestDeps(t, true)
	root := deps.Config.Workspace.Root
	repoA := filepath.Join(root, "github.com", "acme", "repo-a")
	repoB := filepath.Join(root, "github.com", "acme", "repo-b")
	for _, d := range []string{repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "hello.txt"), []byte("hello\nworld\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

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
				"reviewer-1": makeTestClientCfg(testClientPolicy{
					Role: "reviewer",
				}),
				"developer-a": makeTestClientCfg(testClientPolicy{
					Role:            "developer",
					AllowedProjects: []string{"github.com/acme/repo-a"},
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
			{ClientID: "reviewer-1", ClientSecret: "sec-rev"},
			{ClientID: "developer-a", ClientSecret: "sec-dev"},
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

	revSess, closeRev := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "reviewer-1", "sec-rev"))
	defer closeRev()
	devSess, closeDev := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "developer-a", "sec-dev"))
	defer closeDev()

	// Reviewer must NOT see or invoke apply_patch.
	revTools := toolNamesSet(t, revSess)
	if revTools["apply_patch"] || revTools["edit_file"] {
		t.Fatal("expected reviewer-1 NOT to see apply_patch or edit_file in tools/list")
	}
	patch := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+workspace-mcp\n"
	aliasA := security.WorkspaceAlias("github.com/acme/repo-a")
	aliasB := security.WorkspaceAlias("github.com/acme/repo-b")

	if _, err := revSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "apply_patch",
		Arguments: map[string]any{
			"work_dir": aliasA,
			"patch":    patch,
		},
	}); err == nil {
		t.Fatal("expected reviewer-1 CallTool(apply_patch) to be denied")
	}

	// Developer sees apply_patch, succeeds on allowed repo-a, denied on repo-b.
	devTools := toolNamesSet(t, devSess)
	if !devTools["apply_patch"] {
		t.Fatal("expected dev-a to see apply_patch in tools/list")
	}
	if devTools["edit_file"] {
		t.Fatal("expected edit_file NOT to be registered in default apply_patch mode")
	}
	res, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "apply_patch",
		Arguments: map[string]any{
			"work_dir": aliasA,
			"patch":    patch,
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("dev-a apply_patch on repo-a failed: res=%+v err=%v", res, err)
	}
	var parsed workspace.ApplyPatchResult
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &parsed); err != nil {
		t.Fatalf("unmarshal apply_patch result: %v", err)
	}
	if len(parsed.Files) != 1 || parsed.Files[0].Path != "hello.txt" || parsed.TotalAdded != 1 || parsed.TotalRemoved != 1 {
		t.Fatalf("unexpected apply_patch result: %+v", parsed)
	}
	if got, _ := os.ReadFile(filepath.Join(repoA, "hello.txt")); string(got) != "hello\nworkspace-mcp\n" {
		t.Fatalf("unexpected hello.txt contents: %q", string(got))
	}

	deniedRes, deniedErr := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "apply_patch",
		Arguments: map[string]any{
			"work_dir": aliasB,
			"patch":    patch,
		},
	})
	if deniedErr == nil && (deniedRes == nil || !deniedRes.IsError) {
		t.Fatalf("expected dev-a apply_patch on disallowed repo-b to be denied, got res=%+v", deniedRes)
	}
	if got, _ := os.ReadFile(filepath.Join(repoB, "hello.txt")); !strings.Contains(string(got), "world") {
		t.Fatalf("repo-b hello.txt was unexpectedly modified: %q", string(got))
	}
}

func TestEditFileMCPEndToEndMutualExclusionAndRBAC(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Workspace.EditToolMode = config.EditToolModeEditFile
	root := deps.Config.Workspace.Root
	repoA := filepath.Join(root, "github.com", "acme", "repo-a")
	repoB := filepath.Join(root, "github.com", "acme", "repo-b")
	for _, d := range []string{repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "hello.txt"), []byte("hello\nworld\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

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
				"reviewer-1": makeTestClientCfg(testClientPolicy{
					Role: "reviewer",
				}),
				"developer-a": makeTestClientCfg(testClientPolicy{
					Role:            "developer",
					AllowedProjects: []string{"github.com/acme/repo-a"},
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
			{ClientID: "reviewer-1", ClientSecret: "sec-rev"},
			{ClientID: "developer-a", ClientSecret: "sec-dev"},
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

	revSess, closeRev := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "reviewer-1", "sec-rev"))
	defer closeRev()
	devSess, closeDev := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "developer-a", "sec-dev"))
	defer closeDev()

	// Reviewer must NOT see apply_patch or edit_file.
	revTools := toolNamesSet(t, revSess)
	if revTools["apply_patch"] || revTools["edit_file"] {
		t.Fatal("expected reviewer-1 NOT to see apply_patch or edit_file in tools/list")
	}

	// Developer sees ONLY edit_file (mutual exclusion: apply_patch is absent).
	devTools := toolNamesSet(t, devSess)
	if !devTools["edit_file"] {
		t.Fatal("expected dev-a to see edit_file in tools/list")
	}
	if devTools["apply_patch"] {
		t.Fatal("expected apply_patch NOT to be registered in edit_file mode")
	}

	aliasA := security.WorkspaceAlias("github.com/acme/repo-a")
	aliasB := security.WorkspaceAlias("github.com/acme/repo-b")
	filesArg := []map[string]any{
		{
			"path":      "hello.txt",
			"operation": "modify",
			"edits": []map[string]any{
				{"target": "world", "replacement": "workspace-mcp"},
			},
		},
	}

	// Reviewer CallTool(edit_file) must be denied.
	if _, err := revSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "edit_file",
		Arguments: map[string]any{
			"work_dir": aliasA,
			"files":    filesArg,
		},
	}); err == nil {
		t.Fatal("expected reviewer-1 CallTool(edit_file) to be denied")
	}

	// Developer CallTool(apply_patch) must fail when edit_tool_mode=edit_file.
	if _, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "apply_patch",
		Arguments: map[string]any{
			"work_dir": aliasA,
			"patch":    "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+x\n",
		},
	}); err == nil {
		t.Fatal("expected dev-a CallTool(apply_patch) to fail when edit_tool_mode=edit_file")
	}

	// Developer succeeds with edit_file on allowed repo-a.
	res, err := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "edit_file",
		Arguments: map[string]any{
			"work_dir": aliasA,
			"files":    filesArg,
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("dev-a edit_file on repo-a failed: res=%+v err=%v", res, err)
	}
	var parsed workspace.EditFileResult
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &parsed); err != nil {
		t.Fatalf("unmarshal edit_file result: %v", err)
	}
	if len(parsed.Files) != 1 || parsed.Files[0].Path != "hello.txt" || parsed.TotalEdits != 1 {
		t.Fatalf("unexpected edit_file result: %+v", parsed)
	}
	if got, _ := os.ReadFile(filepath.Join(repoA, "hello.txt")); string(got) != "hello\nworkspace-mcp\n" {
		t.Fatalf("unexpected hello.txt contents: %q", string(got))
	}

	// Developer is denied on disallowed repo-b.
	deniedRes, deniedErr := devSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "edit_file",
		Arguments: map[string]any{
			"work_dir": aliasB,
			"files":    filesArg,
		},
	})
	if deniedErr == nil && (deniedRes == nil || !deniedRes.IsError) {
		t.Fatalf("expected dev-a edit_file on disallowed repo-b to be denied, got res=%+v", deniedRes)
	}
	if got, _ := os.ReadFile(filepath.Join(repoB, "hello.txt")); !strings.Contains(string(got), "world") {
		t.Fatalf("repo-b hello.txt was unexpectedly modified: %q", string(got))
	}

	// Audit classification maps edit_file target mismatch cleanly.
	kind, summary := classifyAndSummarizeAuditError("edit_file", auditStatusError, nil, workspace.ErrPatchContextMismatch)
	if kind != auditErrorPatchContextMismatch || summary != "edit_file: target text mismatch" {
		t.Fatalf("audit classification = (%q, %q), want (%q, %q)", kind, summary, auditErrorPatchContextMismatch, "edit_file: target text mismatch")
	}
}
