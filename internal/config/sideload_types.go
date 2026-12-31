package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// SideloadConfig groups all compile-time sideloaded external capabilities under
// a single top-level namespace.
type SideloadConfig struct {
	Subagent       SubagentConfig        `json:"subagent" yaml:"subagent"`
	Assets         AssetsConfig          `json:"assets" yaml:"assets"`
	Blender        BlenderConfig         `json:"blender" yaml:"blender"`
	ComfyUI        ComfyUIConfig         `json:"comfyui" yaml:"comfyui"`
	CustomAPITools []CustomAPIToolConfig `json:"custom_api_tools,omitempty" yaml:"custom_api_tools,omitempty"`
	MCPServers     []MCPServerConfig     `json:"mcp_servers,omitempty" yaml:"mcp_servers,omitempty"`
}

// BlenderConfig configures the optional sideloaded Blender render/export runner.
// When both Endpoint and Binary are empty, blender_run is disabled.
type BlenderConfig struct {
	Endpoint            string   `json:"endpoint" yaml:"endpoint"`
	Binary              string   `json:"binary" yaml:"binary"`
	AuthHeader          string   `json:"auth_header" yaml:"auth_header"`
	AuthTokenEnv        string   `json:"auth_token_env" yaml:"auth_token_env"`
	Timeout             Duration `json:"timeout" yaml:"timeout"`
	QueueWaitTimeout    Duration `json:"queue_wait_timeout" yaml:"queue_wait_timeout"`
	MaxQueueDepth       int      `json:"max_queue_depth" yaml:"max_queue_depth"`
	MaxInputBytes       int64    `json:"max_input_bytes" yaml:"max_input_bytes"`
	MaxOutputBytes      int64    `json:"max_output_bytes" yaml:"max_output_bytes"`
	MaxArtifacts        int      `json:"max_artifacts" yaml:"max_artifacts"`
	MaxTotalOutputBytes int64    `json:"max_total_output_bytes" yaml:"max_total_output_bytes"`
	AllowRedirects      bool     `json:"allow_redirects" yaml:"allow_redirects"`
	AllowPrivateDNS     bool     `json:"allow_private_dns" yaml:"allow_private_dns"`
	AllowedEnv          []string `json:"allowed_env,omitempty" yaml:"allowed_env,omitempty"`
}

// ComfyUIConfig configures the optional sideloaded ComfyUI workflow runner.
// When URL is empty, comfyui_run is disabled.
type ComfyUIConfig struct {
	URL                   string            `json:"url" yaml:"url"`
	WorkflowsDir          string            `json:"workflows_dir" yaml:"workflows_dir"`
	HeadersEnv            map[string]string `json:"headers_env,omitempty" yaml:"headers_env,omitempty"`
	Timeout               Duration          `json:"timeout" yaml:"timeout"`
	PollInterval          Duration          `json:"poll_interval" yaml:"poll_interval"`
	MaxConcurrent         int               `json:"max_concurrent" yaml:"max_concurrent"`
	MaxArtifactBytes      int64             `json:"max_artifact_bytes" yaml:"max_artifact_bytes"`
	MaxArtifacts          int               `json:"max_artifacts" yaml:"max_artifacts"`
	MaxTotalArtifactBytes int64             `json:"max_total_artifact_bytes" yaml:"max_total_artifact_bytes"`
	AllowRedirects        bool              `json:"allow_redirects" yaml:"allow_redirects"`
	AllowPrivateDNS       bool              `json:"allow_private_dns" yaml:"allow_private_dns"`
}

// CustomAPIToolConfig defines a host-reachable custom HTTP API exposed as a single MCP tool.
type CustomAPIToolConfig struct {
	ToolName         string                    `json:"tool_name" yaml:"tool_name"`
	Enabled          *bool                     `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	URL              string                    `json:"url" yaml:"url"`
	Description      string                    `json:"description" yaml:"description"`
	Timeout          Duration                  `json:"timeout" yaml:"timeout"`
	MaxRequestBytes  int64                     `json:"max_request_bytes" yaml:"max_request_bytes"`
	MaxResponseBytes int64                     `json:"max_response_bytes" yaml:"max_response_bytes"`
	MaxConcurrent    int                       `json:"max_concurrent" yaml:"max_concurrent"`
	AllowRedirects   bool                      `json:"allow_redirects" yaml:"allow_redirects"`
	AllowPrivateDNS  bool                      `json:"allow_private_dns" yaml:"allow_private_dns"`
	Endpoints        []CustomAPIEndpointConfig `json:"endpoints" yaml:"endpoints"`
}

// CustomAPIEndpointConfig defines one HTTP endpoint under a CustomAPIToolConfig.
type CustomAPIEndpointConfig struct {
	Name           string            `json:"name" yaml:"name"`
	Path           string            `json:"path" yaml:"path"`
	Method         string            `json:"method" yaml:"method"`
	Headers        map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	HeadersEnv     map[string]string `json:"headers_env,omitempty" yaml:"headers_env,omitempty"`
	PathSchema     json.RawMessage   `json:"path_schema,omitempty" yaml:"path_schema,omitempty"`
	QuerySchema    json.RawMessage   `json:"query_schema,omitempty" yaml:"query_schema,omitempty"`
	BodySchema     json.RawMessage   `json:"body_schema,omitempty" yaml:"body_schema,omitempty"`
	ResponseSchema json.RawMessage   `json:"response_schema,omitempty" yaml:"response_schema,omitempty"`
	ReadOnly       *bool             `json:"read_only,omitempty" yaml:"read_only,omitempty"`
}

// MCPServerConfig configures a downstream Streamable HTTP MCP server whose
// discovered tools are bridged into workspace-mcp at startup.
type MCPServerConfig struct {
	Name              string            `json:"name" yaml:"name"`
	Enabled           *bool             `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	URL               string            `json:"url" yaml:"url"`
	ToolPrefix        string            `json:"tool_prefix,omitempty" yaml:"tool_prefix,omitempty"`
	Required          bool              `json:"required,omitempty" yaml:"required,omitempty"`
	Headers           map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
	HeadersEnv        map[string]string `json:"headers_env,omitempty" yaml:"headers_env,omitempty"`
	AllowedTools      []string          `json:"allowed_tools,omitempty" yaml:"allowed_tools,omitempty"`
	ReadOnlyTools     []string          `json:"read_only_tools,omitempty" yaml:"read_only_tools,omitempty"`
	TrustReadOnlyHint bool              `json:"trust_readonly_hint,omitempty" yaml:"trust_readonly_hint,omitempty"`
	Timeout           Duration          `json:"timeout" yaml:"timeout"`
	MaxConcurrent     int               `json:"max_concurrent" yaml:"max_concurrent"`
	AllowRedirects    bool              `json:"allow_redirects,omitempty" yaml:"allow_redirects,omitempty"`
	AllowPrivateDNS   bool              `json:"allow_private_dns,omitempty" yaml:"allow_private_dns,omitempty"`
}

// DefaultClientConfig returns a baseline BuiltinOAuthClientConfig with omitted-key
// (Unrestricted) allowlist states so programmatic callers can construct clients
// matching config-file omission semantics.
func DefaultClientConfig() BuiltinOAuthClientConfig {
	return BuiltinOAuthClientConfig{
		AllowedTools:         UnrestrictedAllowlist(),
		SideloadAllowedTools: UnrestrictedAllowlist(),
		AllowedProjects:      UnrestrictedAllowlist(),
	}
}

// DefaultCustomAPITool returns a baseline CustomAPIToolConfig with documented defaults.
func DefaultCustomAPITool() CustomAPIToolConfig {
	return CustomAPIToolConfig{
		Timeout:          Duration{Duration: 30 * time.Second},
		MaxRequestBytes:  1 * 1024 * 1024,
		MaxResponseBytes: 2 * 1024 * 1024,
		MaxConcurrent:    4,
	}
}

// DefaultCustomAPIEndpoint returns a baseline CustomAPIEndpointConfig.
func DefaultCustomAPIEndpoint() CustomAPIEndpointConfig {
	return CustomAPIEndpointConfig{}
}

// IsEnabled reports the effective enabled state of a custom API tool (nil defaults to true).
func (t CustomAPIToolConfig) IsEnabled() bool {
	if t.Enabled == nil {
		return true
	}
	return *t.Enabled
}

// DefaultMCPServer returns a baseline MCPServerConfig with documented defaults.
func DefaultMCPServer() MCPServerConfig {
	return MCPServerConfig{
		Timeout:       Duration{Duration: 30 * time.Second},
		MaxConcurrent: 4,
	}
}

// IsEnabled reports the effective enabled state of an MCP server entry (nil defaults to true).
func (s MCPServerConfig) IsEnabled() bool {
	if s.Enabled == nil {
		return true
	}
	return *s.Enabled
}

// UnmarshalJSON seeds default allowlist presence states before decoding a client entry
// so omitted keys in auth.oauth.builtin.clients map entries stay AllowlistUnrestricted.
func (c *BuiltinOAuthClientConfig) UnmarshalJSON(data []byte) error {
	//Why: Reject explicit JSON null so {"clients": {"c": null}} cannot silently fall back
	// to the seeded AllowlistUnrestricted defaults instead of failing closed.
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return fmt.Errorf("builtin OAuth client config cannot be null")
	}
	type clientAlias BuiltinOAuthClientConfig
	aux := clientAlias(DefaultClientConfig())
	if err := decodeStrictJSON(data, &aux); err != nil {
		return err
	}
	*c = BuiltinOAuthClientConfig(aux)
	return nil
}

// UnmarshalJSON seeds documented defaults before decoding a CustomAPIToolConfig entry
// so omitted numeric/duration fields get defaults while explicit <= 0 values fail validation.
func (t *CustomAPIToolConfig) UnmarshalJSON(data []byte) error {
	//Why: Reject explicit JSON null entries in custom_api_tools instead of silently adopting seeded defaults.
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return fmt.Errorf("custom API tool config cannot be null")
	}
	type toolAlias CustomAPIToolConfig
	aux := toolAlias(DefaultCustomAPITool())
	if err := decodeStrictJSON(data, &aux); err != nil {
		return err
	}
	*t = CustomAPIToolConfig(aux)
	return nil
}

// UnmarshalJSON seeds documented defaults before decoding an MCPServerConfig entry
// so omitted numeric/duration fields get defaults while explicit <= 0 values fail validation.
func (s *MCPServerConfig) UnmarshalJSON(data []byte) error {
	//Why: Reject explicit JSON null entries in mcp_servers instead of silently adopting seeded defaults.
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return fmt.Errorf("MCP server config cannot be null")
	}
	type serverAlias MCPServerConfig
	aux := serverAlias(DefaultMCPServer())
	if err := decodeStrictJSON(data, &aux); err != nil {
		return err
	}
	*s = MCPServerConfig(aux)
	return nil
}
