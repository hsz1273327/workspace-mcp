package security

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestAggregateSideloadScopedNamespaceIsolationAndRBAC(t *testing.T) {
	// Server A (prefix "foo") owns canonical key "foo_bar".
	// Server B (prefix "foo_bar") owns canonical key "foo_bar_baz".
	// Client "only-a" has sideload_allowed_tools: ["foo_bar"] -> MUST see "foo" and MUST NOT see "foo_bar".
	// Client "denied-a" has sideload_allowed_tools: ["foo_bar"], denied_tools: ["foo_bar"] -> MUST see neither.
	onlyA := config.DefaultClientConfig()
	onlyA.Role = RoleReviewer
	onlyA.SideloadAllowedTools = config.AllowlistFromSlice([]string{"foo_bar"})

	deniedA := config.DefaultClientConfig()
	deniedA.Role = RoleReviewer
	deniedA.SideloadAllowedTools = config.AllowlistFromSlice([]string{"foo_bar"})
	deniedA.DeniedTools = []string{"foo_bar"}

	devCfg := config.DefaultClientConfig()
	devCfg.Role = RoleDeveloper
	devCfg.SideloadAllowedTools = config.AllowlistFromSlice([]string{"foo_bar", "foo_bar_baz"})

	cfg := config.Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"only-a":   onlyA,
		"denied-a": deniedA,
		"dev":      devCfg,
	}
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "srv_a",
			URL:           "http://127.0.0.1:9001/mcp",
			ToolPrefix:    "foo",
			ExposeMode:    config.MCPExposeModeAction,
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
		{
			Name:          "srv_b",
			URL:           "http://127.0.0.1:9002/mcp",
			ToolPrefix:    "foo_bar",
			ExposeMode:    config.MCPExposeModeAction,
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
	}

	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	authz, err := NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("NewAuthorizerFromPlan: %v", err)
	}
	err = authz.RegisterDynamicSideloadRegistry(nil, []DynamicSideloadAggregate{
		{
			ExposedName: "foo",
			Actions: []DynamicSideloadTool{
				{Name: "foo_bar", ReadOnly: true},
			},
		},
		{
			ExposedName: "foo_bar",
			Actions: []DynamicSideloadTool{
				{Name: "foo_bar_baz", ReadOnly: false},
			},
		},
	})
	if err != nil {
		t.Fatalf("RegisterDynamicSideloadRegistry: %v", err)
	}

	ctxOnlyA := WithOAuthClientID(context.Background(), "only-a")
	ctxDeniedA := WithOAuthClientID(context.Background(), "denied-a")
	ctxDev := WithOAuthClientID(context.Background(), "dev")

	if !authz.AuthorizeTool(ctxOnlyA, "foo") {
		t.Fatal("only-a must see aggregate tool foo")
	}
	if authz.AuthorizeTool(ctxOnlyA, "foo_bar") {
		t.Fatal("only-a MUST NOT see server B aggregate tool foo_bar via server A canonical key foo_bar")
	}
	if !authz.AuthorizeSideloadAction(ctxOnlyA, "foo_bar") {
		t.Fatal("only-a must be authorized for canonical action foo_bar")
	}
	if authz.AuthorizeSideloadAction(ctxOnlyA, "foo_bar_baz") {
		t.Fatal("only-a must NOT be authorized for canonical action foo_bar_baz")
	}

	if authz.AuthorizeTool(ctxDeniedA, "foo") {
		t.Fatal("denied-a with 0 authorized actions must NOT see aggregate tool foo")
	}
	if authz.AuthorizeSideloadAction(ctxDeniedA, "foo_bar") {
		t.Fatal("denied-a must be denied canonical action foo_bar")
	}

	if !authz.AuthorizeTool(ctxDev, "foo") || !authz.AuthorizeTool(ctxDev, "foo_bar") {
		t.Fatal("dev must see both aggregate tools")
	}
	if !authz.AuthorizeSideloadWrite(ctxDev, "foo_bar_baz") {
		t.Fatal("dev must be permitted write action foo_bar_baz")
	}
}

func TestAggregateSideloadEnforcesSingleWriterInvariant(t *testing.T) {
	w1 := config.DefaultClientConfig()
	w1.AllowedTools = config.AllowlistFromSlice([]string{"read_file"})
	w1.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_render"})

	w2 := config.DefaultClientConfig()
	w2.AllowedTools = config.AllowlistFromSlice([]string{"read_file"})
	w2.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_export"})

	cfg := config.Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
	cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
		"writer-1": w1,
		"writer-2": w2,
	}
	cfg.Sideload.MCPServers = []config.MCPServerConfig{
		{
			Name:          "blender",
			URL:           "http://127.0.0.1:9001/mcp",
			ToolPrefix:    "bl",
			ExposeMode:    config.MCPExposeModeAction,
			Timeout:       config.Duration{Duration: 5 * time.Second},
			MaxConcurrent: 2,
		},
	}

	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	authz, err := NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("NewAuthorizerFromPlan: %v", err)
	}
	err = authz.RegisterDynamicSideloadRegistry(nil, []DynamicSideloadAggregate{{
		ExposedName: "bl",
		Actions: []DynamicSideloadTool{
			{Name: "bl_render", ReadOnly: false},
			{Name: "bl_export", ReadOnly: false},
		},
	}})
	if err == nil || !strings.Contains(err.Error(), "at most one write-capable client") {
		t.Fatalf("expected single-writer-client violation, got %v", err)

	}
}
