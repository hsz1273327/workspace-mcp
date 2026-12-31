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

func newWireContractDeveloperSession(t *testing.T, allowedProjects []string) (*sdkmcp.ClientSession, string, func()) {
	t.Helper()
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
					Role:            "developer",
					AllowedProjects: allowedProjects,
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
	sess, closeSess := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "developer-1", "sec-dev"))
	cleanup := func() {
		closeSess()
		httpSrv.Close()
	}
	return sess, deps.Config.Workspace.Root, cleanup
}

func serializeToolSchemasByName(t *testing.T, tools []*sdkmcp.Tool) map[string]string {
	t.Helper()
	out := make(map[string]string, len(tools))
	for _, tool := range tools {
		payload, err := json.Marshal(struct {
			Description string `json:"description"`
			InputSchema any    `json:"inputSchema"`
		}{
			Description: tool.Description,
			InputSchema: tool.InputSchema,
		})
		if err != nil {
			t.Fatalf("marshal tool %s: %v", tool.Name, err)
		}
		out[tool.Name] = string(payload)
	}
	return out
}

func TestMCPWireContract_CanonicalApplyPatchSchemaAndToolDescriptions(t *testing.T) {
	// Build two independent server instances so determinism is verified across
	// separate schema-generation passes rather than cached on a single server.
	sess1, _, close1 := newWireContractDeveloperSession(t, nil)
	defer close1()
	sess2, _, close2 := newWireContractDeveloperSession(t, nil)
	defer close2()

	list1, err := sess1.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools (server 1): %v", err)
	}
	list2, err := sess2.ListTools(context.Background(), &sdkmcp.ListToolsParams{})
	if err != nil {
		t.Fatalf("ListTools (server 2): %v", err)
	}

	schemas1 := serializeToolSchemasByName(t, list1.Tools)
	schemas2 := serializeToolSchemasByName(t, list2.Tools)
	if len(schemas1) != len(schemas2) {
		t.Fatalf("tool count mismatch across independent servers: %d vs %d", len(schemas1), len(schemas2))
	}
	for name, s1 := range schemas1 {
		s2, ok := schemas2[name]
		if !ok {
			t.Fatalf("tool %q present on server 1 but missing on server 2", name)
		}
		if s1 != s2 {
			t.Fatalf("tool %q serialized schema differs across independent servers:\nserver1=%s\nserver2=%s", name, s1, s2)
		}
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
		var schemaObj struct {
			Properties map[string]struct {
				Description string `json:"description"`
			} `json:"properties"`
		}
		if err := json.Unmarshal(schemaBytes, &schemaObj); err != nil {
			t.Fatalf("unmarshal apply_patch schema: %v (raw=%s)", err, string(schemaBytes))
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
	repoRel := "github.com/acme/wire-repo"
	sess, root, cleanup := newWireContractDeveloperSession(t, []string{repoRel})
	defer cleanup()

	repoDir := filepath.Join(root, filepath.FromSlash(repoRel))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	orig := "hello\nworld\n"
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	alias := security.WorkspaceAlias(repoRel)

	// Positive control: confirm auth, alias resolution, and apply_patch wiring
	// succeed for a canonical diff --git patch on this same session.
	controlPatch := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+ok\n"
	ctrlRes, ctrlErr := sess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "apply_patch",
		Arguments: map[string]any{
			"work_dir": alias,
			"patch":    controlPatch,
			"dry_run":  true,
		},
	})
	if ctrlErr != nil || ctrlRes == nil || ctrlRes.IsError {
		t.Fatalf("positive-control canonical dry_run failed: res=%+v err=%v", ctrlRes, ctrlErr)
	}

	rejectedPatches := []struct {
		name     string
		patch    string
		wantText string
	}{
		{
			name:     "preamble",
			patch:    "note\ndiff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+bad\n",
			wantText: "unexpected content before first diff header",
		},
		{
			name:     "miscounted_plain_diff_u",
			patch:    "--- hello.txt\n+++ hello.txt\n@@ -1,9 +1,9 @@\n hello\n-world\n+bad\n",
			wantText: "invalid unified diff",
		},
		{
			name:     "mixed_git_and_plain",
			patch:    "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,9 +1,9 @@\n hello\n-world\n+bad\n--- hello.txt\n+++ hello.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+hijack\n",
			wantText: "invalid unified diff",
		},
		{
			name:     "dot_git_metadata",
			patch:    "diff --git a/.git/HEAD b/.git/HEAD\n--- a/.git/HEAD\n+++ b/.git/HEAD\n@@ -0,0 +1,1 @@\n+bad\n",
			wantText: "unsafe patch path",
		},
		{
			name:     "path_traversal",
			patch:    "diff --git a/../outside.txt b/../outside.txt\nnew file mode 100644\n--- /dev/null\n+++ b/../outside.txt\n@@ -0,0 +1,1 @@\n+bad\n",
			wantText: "unsafe patch path",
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
			if callErr != nil {
				t.Fatalf("%s: expected tool error result (IsError=true), got RPC err=%v", tc.name, callErr)
			}
			if res == nil || !res.IsError {
				t.Fatalf("%s: expected fail-closed IsError=true result, got res=%+v", tc.name, res)
			}
			var msg strings.Builder
			for _, c := range res.Content {
				if tc, ok := c.(*sdkmcp.TextContent); ok {
					msg.WriteString(tc.Text)
				}
			}
			if !strings.Contains(msg.String(), tc.wantText) {
				t.Fatalf("%s: expected error text containing %q, got %q", tc.name, tc.wantText, msg.String())
			}
			got, readErr := os.ReadFile(filepath.Join(repoDir, "hello.txt"))
			if readErr != nil || string(got) != orig {
				t.Fatalf("%s mutated hello.txt: %q err=%v", tc.name, string(got), readErr)
			}
		})
	}
}
