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

func TestAggregateSideloadSingleWriterAllowAndRoleMatrix(t *testing.T) {
	makeCfg := func(clients map[string]config.BuiltinOAuthClientConfig) *config.Config {
		cfg := config.Default()
		cfg.Workspace.Root = t.TempDir()
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.LocalDevBypass = false
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/callback"}
		cfg.Auth.OAuth.Builtin.Clients = clients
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
		return cfg
	}

	t.Run("two_reviewers_with_readonly_dynamic_actions_succeed", func(t *testing.T) {
		r1 := config.DefaultClientConfig()
		r1.Role = RoleReviewer
		r1.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_info"})
		r2 := config.DefaultClientConfig()
		r2.Role = RoleReviewer
		r2.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_info"})

		plan, err := config.Resolve(makeCfg(map[string]config.BuiltinOAuthClientConfig{"rev-1": r1, "rev-2": r2}))
		if err != nil {
			t.Fatalf("config.Resolve: %v", err)
		}
		authz, err := NewAuthorizerFromPlan(plan)
		if err != nil {
			t.Fatalf("NewAuthorizerFromPlan: %v", err)
		}
		err = authz.RegisterDynamicSideloadRegistry(nil, []DynamicSideloadAggregate{{
			ExposedName: "bl",
			Actions:     []DynamicSideloadTool{{Name: "bl_info", ReadOnly: true}},
		}})
		if err != nil {
			t.Fatalf("expected two read-only reviewers to succeed, got %v", err)
		}
	})

	t.Run("reviewer_with_write_action_not_counted_as_writer_and_denied_at_call", func(t *testing.T) {
		rev := config.DefaultClientConfig()
		rev.Role = RoleReviewer
		rev.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_info", "bl_render"})

		dev := config.DefaultClientConfig()
		dev.Role = RoleDeveloper
		dev.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_render"})

		plan, err := config.Resolve(makeCfg(map[string]config.BuiltinOAuthClientConfig{"rev": rev, "dev": dev}))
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
				{Name: "bl_info", ReadOnly: true},
				{Name: "bl_render", ReadOnly: false},
			},
		}})
		if err != nil {
			t.Fatalf("expected reviewer+developer to satisfy single-writer invariant, got %v", err)
		}
		ctxRev := WithOAuthClientID(context.Background(), "rev")
		if !authz.AuthorizeSideloadAction(ctxRev, "bl_info") {
			t.Fatal("reviewer expected to access read-only bl_info")
		}
		if authz.AuthorizeSideloadAction(ctxRev, "bl_render") || authz.AuthorizeSideloadWrite(ctxRev, "bl_render") {
			t.Fatal("reviewer MUST be denied write action bl_render at call time")
		}
		ctxDev := WithOAuthClientID(context.Background(), "dev")
		if !authz.AuthorizeSideloadAction(ctxDev, "bl_render") || !authz.AuthorizeSideloadWrite(ctxDev, "bl_render") {
			t.Fatal("developer expected to access write action bl_render")
		}
	})

	t.Run("roleless_client_with_dynamic_write_counts_as_writer", func(t *testing.T) {
		dev := config.DefaultClientConfig()
		dev.Role = RoleDeveloper
		dev.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_info"})

		roleless := config.DefaultClientConfig()
		roleless.AllowedTools = config.AllowlistFromSlice([]string{"read_file"})
		roleless.SideloadAllowedTools = config.AllowlistFromSlice([]string{"bl_render"})

		plan, err := config.Resolve(makeCfg(map[string]config.BuiltinOAuthClientConfig{"dev": dev, "custom": roleless}))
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
				{Name: "bl_info", ReadOnly: true},
				{Name: "bl_render", ReadOnly: false},
			},
		}})
		if err == nil || !strings.Contains(err.Error(), "at most one write-capable client") {
			t.Fatalf("expected roleless dynamic writer + developer to fail single-writer check, got %v", err)
		}
	})
}
