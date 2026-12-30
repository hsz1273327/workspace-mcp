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
)

func TestMCPWireContract_CanonicalApplyPatchSchemaAndToolDescriptions(t *testing.T) {
	deps := newTestDeps(t, true)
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
				"developer-1": makeTestClientCfg(testClientPolicy{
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
			{ClientID: "developer-1", ClientSecret: "sec-dev"},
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

	sess, closeSess := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "developer-1", "sec-dev"))
	defer closeSess()

	list1, err := sess.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools (1): %v", err)
	}
	list2, err := sess.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools (2): %v", err)
	}

	b1, err := json.Marshal(list1.Tools)
	if err != nil {
		t.Fatalf("marshal list1: %v", err)
	}
	b2, err := json.Marshal(list2.Tools)
	if err != nil {
		t.Fatalf("marshal list2: %v", err)
	}
	if string(b1) != string(b2) {
		t.Fatal("tools/list JSON Schema serialization is not deterministic across consecutive calls")
	}

	forbiddenPhrases := []string{
		"git diff / diff -u",
		"diff -u format",
		"traditional diff -u",
		"multi-format",
		"auto-detect format",
	}

	var foundApplyPatch bool
	for _, tool := range list1.Tools {
		schemaBytes, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatalf("marshal InputSchema for %s: %v", tool.Name, err)
		}
		combined := strings.ToLower(tool.Description + "\n" + string(schemaBytes))
		for _, phrase := range forbiddenPhrases {
			if strings.Contains(combined, phrase) {
				t.Fatalf("tool %q advertises forbidden legacy/multi-format phrasing %q", tool.Name, phrase)
			}
		}

		if tool.Name != "apply_patch" {
			continue
		}
		foundApplyPatch = true
		for _, req := range []string{"diff --git a/<path> b/<path>", "go-gitdiff"} {
			if !strings.Contains(tool.Description, req) {
				t.Fatalf("apply_patch description missing canonical contract phrase %q: %s", req, tool.Description)
			}
		}
		schemaStr := string(schemaBytes)
		var schemaObj struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(schemaBytes, &schemaObj); err != nil {
			t.Fatalf("unmarshal apply_patch schema: %v (raw=%s)", err, schemaStr)
		}
		patchDesc := schemaObj.Properties["patch"].Description
		for _, req := range []string{"diff --git a/<path> b/<path>", "go-gitdiff"} {
			if !strings.Contains(patchDesc, req) {
				t.Fatalf("apply_patch.patch schema description missing canonical contract phrase %q: %s", req, patchDesc)
			}
		}
	}
	if !foundApplyPatch {
		t.Fatal("expected apply_patch to be registered in default mode")
	}
}

func TestMCPWireContract_ApplyPatchFailsClosedOnNonCanonical(t *testing.T) {
	deps := newTestDeps(t, true)
	root := deps.Config.Workspace.Root
	repoRel := "github.com/acme/wire-repo"
	repoDir := filepath.Join(root, filepath.FromSlash(repoRel))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	orig := "hello\nworld\n"
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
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
				"developer-1": makeTestClientCfg(testClientPolicy{
					Role:            "developer",
					AllowedProjects: []string{repoRel},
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
			{ClientID: "developer-1", ClientSecret: "sec-dev"},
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

	sess, closeSess := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "developer-1", "sec-dev"))
	defer closeSess()

	alias := security.WorkspaceAlias(repoRel)
	rejectedPatches := []struct {
		name  string
		patch string
	}{
		{
			name:  "preamble",
			patch: "note\ndiff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+bad\n",
		},
		{
			name:  "miscounted_plain_diff_u",
			patch: "--- hello.txt\n+++ hello.txt\n@@ -1,9 +1,9 @@\n hello\n-world\n+bad\n",
		},
		{
			name:  "mixed_git_and_plain",
			patch: "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,9 +1,9 @@\n hello\n-world\n+bad\n--- hello.txt\n+++ hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+hijack\n",
		},
		{
			name:  "dot_git_metadata",
			patch: "diff --git a/.git/HEAD b/.git/HEAD\n--- a/.git/HEAD\n+++ b/.git/HEAD\n@@ -0,0 +1,1 @@\n+bad\n",
		},
		{
			name:  "path_traversal",
			patch: "diff --git a/../outside.txt b/../outside.txt\nnew file mode 100644\n--- /dev/null\n+++ b/../outside.txt\n@@ -0,0 +1,1 @@\n+bad\n",
		},
	}

	for _, tc := range rejectedPatches {
		t.Run(tc.name, func(t *testing.T) {
			res, callErr := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
				Name: "apply_patch",
				Arguments: map[string]any{
					"work_dir": alias,
					"patch":    tc.patch,
				},
			})
			if callErr == nil && (res == nil || !res.IsError) {
				t.Fatalf("%s: expected fail-closed error result, got res=%+v", tc.name, res)
			}
			got, readErr := os.ReadFile(filepath.Join(repoDir, "hello.txt"))
			if readErr != nil || string(got) != orig {
				t.Fatalf("%s mutated hello.txt: %q err=%v", tc.name, string(got), readErr)
			}
		})
	}
}
