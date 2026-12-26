package mcp

import (
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type testClientPolicy struct {
	Role                  string
	AllowedTools          []string
	DeniedTools           []string
	AllowedProjects       []string
	AllowSharedSpaceWrite bool
	AllowSubagentReview   bool
	AllowSubagentDispatch bool
	MaxBGWaitTimeout      time.Duration
}

func makeTestClientCfg(p testClientPolicy) config.BuiltinOAuthClientConfig {
	c := config.DefaultClientConfig()
	c.Role = p.Role
	if len(p.AllowedTools) > 0 {
		c.AllowedTools = config.AllowlistFromSlice(p.AllowedTools)
	}
	c.DeniedTools = p.DeniedTools
	if len(p.AllowedProjects) > 0 {
		c.AllowedProjects = config.AllowlistFromSlice(p.AllowedProjects)
	}
	c.AllowSharedSpaceWrite = p.AllowSharedSpaceWrite
	c.AllowSubagentReview = p.AllowSubagentReview
	c.AllowSubagentDispatch = p.AllowSubagentDispatch
	c.MaxBGWaitTimeout = config.Duration{Duration: p.MaxBGWaitTimeout}
	return c
}

func newTestAuthorizer(t *testing.T, baseCfg *config.Config, policies map[string]testClientPolicy) *security.ClientAuthorizer {
	t.Helper()
	var cfg *config.Config
	if baseCfg != nil {
		cp := *baseCfg
		cfg = &cp
	} else {
		cfg = config.Default()
	}
	if cfg.Workspace.Root == "" {
		cfg.Workspace.Root = "/tmp/workspace-mcp-test"
	}
	if len(policies) == 0 {
		cfg.Auth.LocalDevBypass = true
		cfg.Auth.OAuth.Builtin.Clients = nil
	} else {
		cfg.Auth.LocalDevBypass = false
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
		clients := make(map[string]config.BuiltinOAuthClientConfig, len(policies))
		for id, p := range policies {
			clients[id] = makeTestClientCfg(p)
		}
		cfg.Auth.OAuth.Builtin.Clients = clients
	}
	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("newTestAuthorizer config.Resolve: %v", err)
	}
	authz, err := security.NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("newTestAuthorizer NewAuthorizerFromPlan: %v", err)
	}
	registerTestAuthorizerPlan(t, authz, plan)
	return authz
}
