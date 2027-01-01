package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func baseMCPTestConfig() *Config {
	cfg := Default()
	cfg.Server.WriteTimeout = Duration{Duration: 120 * time.Second}
	cfg.Execution.MaxBGWaitTimeout = Duration{Duration: 5 * time.Second}
	cfg.Execution.DefaultBGWaitTimeout = Duration{Duration: 5 * time.Second}
	cfg.Workspace.Root = "/tmp/ws"
	cfg.Auth.Mode = "oauth"
	cfg.Auth.LocalDevBypass = true
	cfg.Server.ListenAddr = "127.0.0.1:8080"
	return cfg
}

func TestMCPServerConfigDefaultsAndJSONNull(t *testing.T) {
	var srv MCPServerConfig
	if err := json.Unmarshal([]byte(`{"name":"blender","url":"http://127.0.0.1:9001/mcp"}`), &srv); err != nil {
		t.Fatalf("unexpected unmarshal error: %v", err)
	}
	if srv.Timeout.Duration != 30*time.Second {
		t.Fatalf("expected default timeout 30s, got %s", srv.Timeout.Duration)
	}
	if srv.MaxConcurrent != 4 {
		t.Fatalf("expected default max_concurrent 4, got %d", srv.MaxConcurrent)
	}
	if !srv.IsEnabled() {
		t.Fatal("expected nil enabled to default to true")
	}

	if err := json.Unmarshal([]byte(`null`), &srv); err == nil {
		t.Fatal("expected explicit JSON null to fail")
	}
}

func TestValidateMCPServersAndSecrets(t *testing.T) {
	cfg := baseMCPTestConfig()
	srv := DefaultMCPServer()
	srv.Name = "blender"
	srv.URL = "http://127.0.0.1:9001/mcp"
	srv.ToolPrefix = "bl"
	srv.Headers = map[string]string{"User-Agent": "workspace-mcp"}
	srv.HeadersEnv = map[string]string{"Authorization": "BLENDER_MCP_TOKEN"}
	srv.AllowedTools = []string{"scene_info", "render_frame"}
	srv.ReadOnlyTools = []string{"scene_info"}
	cfg.Sideload.MCPServers = []MCPServerConfig{srv}

	plan, err := Resolve(cfg)
	if err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}
	foundSecret := false
	for _, name := range plan.SecretEnvNames() {
		if name == "BLENDER_MCP_TOKEN" {
			foundSecret = true
		}
	}
	if !foundSecret {
		t.Fatalf("expected BLENDER_MCP_TOKEN in SecretEnvNames, got %v", plan.SecretEnvNames())
	}
}

func TestValidateMCPServersRejectsInvalidCases(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(c *Config)
		wantErr string
	}{
		{
			name: "duplicate server name",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "srv_a", "http://127.0.0.1:9001/mcp"
				b := DefaultMCPServer()
				b.Name, b.URL, b.ToolPrefix = "srv_a", "http://127.0.0.1:9002/mcp", "srv_b"
				c.Sideload.MCPServers = []MCPServerConfig{a, b}
			},
			wantErr: "duplicate name",
		},
		{
			name: "colliding effective tool_prefix",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "alpha", "http://127.0.0.1:9001/mcp"
				b := DefaultMCPServer()
				b.Name, b.URL, b.ToolPrefix = "beta", "http://127.0.0.1:9002/mcp", "alpha"
				c.Sideload.MCPServers = []MCPServerConfig{a, b}
			},
			wantErr: "collides",
		},
		{
			name: "public http url rejected",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "remote", "http://example.com/mcp"
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: ".url:",
		},
		{
			name: "whitespace padded url rejected",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "remote", " http://127.0.0.1:9001/mcp"
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "whitespace",
		},
		{
			name: "timeout exceeds server write_timeout",
			mutate: func(c *Config) {
				c.Server.WriteTimeout = Duration{Duration: 10 * time.Second}
				a := DefaultMCPServer()
				a.Name, a.URL = "slow", "http://127.0.0.1:9001/mcp"
				a.Timeout = Duration{Duration: 10 * time.Second}
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "write_timeout",
		},
		{
			name: "header overlap between headers and headers_env",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "hdr", "http://127.0.0.1:9001/mcp"
				a.Headers = map[string]string{"User-Agent": "static"}
				a.HeadersEnv = map[string]string{"user-agent": "MY_SECRET"}
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "both headers and headers_env",
		},
		{
			name: "duplicate allowed_tools entry",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "dup", "http://127.0.0.1:9001/mcp"
				a.AllowedTools = []string{"ping", "ping"}
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "duplicate tool name",
		},
		{
			name: "read_only_tools not in allowed_tools rejected",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "ro", "http://127.0.0.1:9001/mcp"
				a.AllowedTools = []string{"ping"}
				a.ReadOnlyTools = []string{"other"}
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "allowed_tools",
		},
		{
			name: "reserved headers_env name rejected",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "res", "http://127.0.0.1:9001/mcp"
				a.HeadersEnv = map[string]string{"Host": "MY_HOST"}
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "headers_env",
		},
		{
			name: "max_concurrent out of range",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "conc", "http://127.0.0.1:9001/mcp"
				a.MaxConcurrent = 64
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "max_concurrent",
		},
		{
			name: "invalid expose_mode rejected",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "badmode", "http://127.0.0.1:9001/mcp"
				a.ExposeMode = "grouped"
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "expose_mode",
		},
		{
			name: "single-char tool_prefix rejected in action mode",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "short", "http://127.0.0.1:9001/mcp"
				a.ToolPrefix = "a"
				a.ExposeMode = MCPExposeModeAction
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "action mode",
		},
		{
			name: "action mode prefix colliding with built-in tool rejected",
			mutate: func(c *Config) {
				a := DefaultMCPServer()
				a.Name, a.URL = "custom", "http://127.0.0.1:9001/mcp"
				a.ToolPrefix = "read_file"
				a.ExposeMode = MCPExposeModeAction
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "collides with an existing built-in or custom_api_tools name",
		},
		{
			name: "action mode prefix colliding with custom_api_tools rejected",
			mutate: func(c *Config) {
				ct := DefaultCustomAPITool()
				ct.ToolName = "weather_api"
				ct.URL = "https://api.example.com"
				ct.Endpoints = []CustomAPIEndpointConfig{{
					Name:   "forecast",
					Path:   "/v1/forecast",
					Method: "GET",
				}}
				c.Sideload.CustomAPITools = []CustomAPIToolConfig{ct}

				a := DefaultMCPServer()
				a.Name, a.URL = "weather_srv", "http://127.0.0.1:9001/mcp"
				a.ToolPrefix = "weather_api"
				a.ExposeMode = MCPExposeModeAction
				c.Sideload.MCPServers = []MCPServerConfig{a}
			},
			wantErr: "collides with an existing built-in or custom_api_tools name",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseMCPTestConfig()
			tc.mutate(cfg)
			_, err := Resolve(cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestValidateMCPServersActionAndCompactOptions(t *testing.T) {
	cfg := baseMCPTestConfig()
	directSrv := DefaultMCPServer()
	directSrv.Name = "short_direct"
	directSrv.ToolPrefix = "a"
	directSrv.URL = "http://127.0.0.1:9001/mcp"
	directSrv.CompactDescriptions = true

	actionSrv := DefaultMCPServer()
	actionSrv.Name = "blender"
	actionSrv.ToolPrefix = "bl"
	actionSrv.ExposeMode = MCPExposeModeAction
	actionSrv.CompactDescriptions = true
	actionSrv.URL = "http://127.0.0.1:9002/mcp"

	cfg.Sideload.MCPServers = []MCPServerConfig{directSrv, actionSrv}
	plan, err := Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	got := plan.Config().Sideload.MCPServers
	if got[0].EffectiveExposeMode() != MCPExposeModeDirect || !got[0].CompactDescriptions {
		t.Fatalf("unexpected direct server config: %+v", got[0])
	}
	if got[1].EffectiveExposeMode() != MCPExposeModeAction || !got[1].CompactDescriptions {
		t.Fatalf("unexpected action server config: %+v", got[1])
	}

}
