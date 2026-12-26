package config

import (
	"testing"
)

func TestValidateServerEndpointPaths_RejectsServeMuxWildcardBraces(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
	}{
		{"mcp_path_open_brace", func(c *Config) { c.Server.MCPPath = "/mcp/{id" }},
		{"mcp_path_wildcard", func(c *Config) { c.Server.MCPPath = "/mcp/{id}" }},
		{"health_path_wildcard", func(c *Config) { c.Server.HealthPath = "/{x}" }},
		{"tasks_path_wildcard", func(c *Config) {
			c.Server.TasksUIEnabled = true
			c.Server.TasksPath = "/tasks/{id}"
		}},
		{"review_http_path_wildcard", func(c *Config) {
			c.Sideload.Subagent.Enabled = true
			c.Sideload.Subagent.ReviewHTTP.Enabled = true
			c.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "REVIEW_HTTP_TOKEN"
			c.Sideload.Subagent.ReviewHTTP.Path = "/v1/{review}"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Auth.LocalDevBypass = true
			cfg.Workspace.Root = t.TempDir()
			tc.mutate(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected Validate() to reject ServeMux wildcard braces for %s", tc.name)
			}
		})
	}
}
