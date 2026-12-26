package config

import "testing"

func validR8TestConfig(t *testing.T) *Config {
	t.Helper()
	cfg := Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = t.TempDir()
	return cfg
}

func TestR8RejectsUncleanEndpointPaths(t *testing.T) {
	unclean := []string{
		"/../admin",
		"/mcp/../admin",
		"//mcp",
		"/mcp//v1",
		"/mcp/",
		"/mcp/./v1",
		"/mcp\\v1",
	}

	for _, bad := range unclean {
		t.Run("mcp_path_"+bad, func(t *testing.T) {
			c := validR8TestConfig(t)
			c.Server.MCPPath = bad
			if err := c.Validate(); err == nil {
				t.Fatalf("expected unclean server.mcp_path %q to fail validation", bad)
			}
		})
		t.Run("health_path_"+bad, func(t *testing.T) {
			c := validR8TestConfig(t)
			c.Server.HealthPath = bad
			if err := c.Validate(); err == nil {
				t.Fatalf("expected unclean server.health_path %q to fail validation", bad)
			}
		})
		t.Run("tasks_path_"+bad, func(t *testing.T) {
			c := validR8TestConfig(t)
			c.Server.TasksUIEnabled = true
			c.Server.TasksPath = bad
			if err := c.Validate(); err == nil {
				t.Fatalf("expected unclean server.tasks_path %q to fail validation", bad)
			}
		})
		t.Run("review_http_path_"+bad, func(t *testing.T) {
			c := validR8TestConfig(t)
			c.Sideload.Subagent.Enabled = true
			c.Sideload.Subagent.Runtime = "direct"
			c.Sideload.Subagent.ReviewHTTP.Enabled = true
			c.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "WORKSPACE_MCP_REVIEW_TOKEN"
			c.Sideload.Subagent.ReviewHTTP.Path = bad
			if err := c.Validate(); err == nil {
				t.Fatalf("expected unclean subagent.review_http.path %q to fail validation", bad)
			}
		})
	}

	// Verify clean paths remain valid (including "/" for mcp_path).
	c := validR8TestConfig(t)
	c.Server.MCPPath = "/"
	c.Server.HealthPath = "/healthz"
	c.Server.TasksUIEnabled = true
	c.Server.TasksPath = "/ops/tasks"
	c.Sideload.Subagent.Enabled = true
	c.Sideload.Subagent.Runtime = "direct"
	c.Sideload.Subagent.ReviewHTTP.Enabled = true
	c.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "WORKSPACE_MCP_REVIEW_TOKEN"
	c.Sideload.Subagent.ReviewHTTP.Path = "/v1/review"
	if err := c.Validate(); err != nil {
		t.Fatalf("expected clean endpoint paths to pass validation, got: %v", err)
	}
}
