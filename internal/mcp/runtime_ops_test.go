package mcp

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestRuntimeOpsMCPDiagnosticsAndRBACGating(t *testing.T) {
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
				"reviewer-ops":  makeTestClientCfg(testClientPolicy{Role: "reviewer"}),
				"developer-ops": makeTestClientCfg(testClientPolicy{Role: "developer"}),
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
			{ClientID: "reviewer-ops", ClientSecret: "sec-rev"},
			{ClientID: "developer-ops", ClientSecret: "sec-dev"},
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

	revSess, closeRev := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "reviewer-ops", "sec-rev"))
	defer closeRev()
	devSess, closeDev := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "developer-ops", "sec-dev"))
	defer closeDev()

	ctx := context.Background()

	// Reviewer can run diagnostics...
	diagRes, err := revSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "runtime_ops",
		Arguments: map[string]any{"action": "diagnostics"},
	})
	if err != nil || diagRes.IsError {
		t.Fatalf("reviewer runtime_ops(diagnostics) failed: res=%+v err=%v", diagRes, err)
	}
	var diag task.RuntimeDiagnostics
	if err := json.Unmarshal([]byte(diagRes.Content[0].(*sdkmcp.TextContent).Text), &diag); err != nil {
		t.Fatalf("unmarshal diagnostics: %v", err)
	}
	if diag.GoRuntime.Goroutines <= 0 {
		t.Fatalf("expected positive goroutine count, got %+v", diag)
	}

	// ...but reviewer is DENIED gc!
	gcDenied, gcErr := revSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "runtime_ops",
		Arguments: map[string]any{"action": "gc"},
	})
	if gcErr == nil && (gcDenied == nil || !gcDenied.IsError) {
		t.Fatalf("expected reviewer runtime_ops(gc) to be denied, got res=%+v", gcDenied)
	}

	// Developer can run gc (defaults to dry_run=true).
	gcRes, err := devSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "runtime_ops",
		Arguments: map[string]any{"action": "gc"},
	})
	if err != nil || gcRes.IsError {
		t.Fatalf("developer runtime_ops(gc) failed: res=%+v err=%v", gcRes, err)
	}
	var gcOut task.RuntimeGCResult
	if err := json.Unmarshal([]byte(gcRes.Content[0].(*sdkmcp.TextContent).Text), &gcOut); err != nil {
		t.Fatalf("unmarshal gc result: %v", err)
	}
	if !gcOut.DryRun {
		t.Fatalf("expected runtime_ops(gc) to default to dry_run=true, got %+v", gcOut)
	}
}

func TestRuntimeOpsGCDeniedForProjectScopedDeveloper(t *testing.T) {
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
				"scoped-dev": makeTestClientCfg(testClientPolicy{
					Role:            "developer",
					AllowedProjects: []string{"github.com/acme/demo"},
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
			{ClientID: "scoped-dev", ClientSecret: "sec-scoped"},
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

	scopedSess, closeScoped := connectOAuthSession(t, httpSrv, issueTestOAuthToken(t, handler, "scoped-dev", "sec-scoped"))
	defer closeScoped()

	ctx := context.Background()

	// Project-scoped developer MUST be denied global runtime_ops(action="diagnostics").
	diagRes, diagErr := scopedSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "runtime_ops",
		Arguments: map[string]any{"action": "diagnostics"},
	})
	if diagErr == nil && (diagRes == nil || !diagRes.IsError) {
		t.Fatalf("expected project-scoped developer to be denied global runtime_ops(diagnostics), got res=%+v", diagRes)
	}

	// Project-scoped developer MUST be denied global runtime_ops(action="gc").
	gcRes, gcErr := scopedSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name:      "runtime_ops",
		Arguments: map[string]any{"action": "gc"},
	})
	if gcErr == nil && (gcRes == nil || !gcRes.IsError) {
		t.Fatalf("expected project-scoped developer to be denied global runtime_ops(gc), got res=%+v", gcRes)
	}
}
