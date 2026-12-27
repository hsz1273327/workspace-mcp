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
	if toolNamesSet(t, revSess)["apply_patch"] {
		t.Fatal("expected reviewer-1 NOT to see apply_patch in tools/list")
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
	if !toolNamesSet(t, devSess)["apply_patch"] {
		t.Fatal("expected dev-a to see apply_patch in tools/list")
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
