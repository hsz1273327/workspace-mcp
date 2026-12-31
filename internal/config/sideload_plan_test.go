package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadBytes_StrictYAMLRejectsUnsafeConstructs(t *testing.T) {
	base := "auth:\n  local_dev_bypass: true\nworkspace:\n  root: /tmp/ws\n"
	cases := []struct {
		name    string
		raw     string
		wantErr string
	}{
		{
			name:    "anchor and alias",
			raw:     base + "server:\n  listen_addr: &a \"127.0.0.1:8080\"\n  mcp_path: *a\n",
			wantErr: "anchor",
		},
		{
			name:    "merge key",
			raw:     base + "server:\n  <<:\n    listen_addr: \"127.0.0.1:8080\"\n",
			wantErr: "merge",
		},
		{
			name:    "multi-document YAML",
			raw:     base + "---\nserver:\n  listen_addr: \"127.0.0.1:8080\"\n",
			wantErr: "multi-document",
		},
		{
			name:    "duplicate key",
			raw:     base + "server:\n  listen_addr: \"127.0.0.1:8080\"\n  listen_addr: \"127.0.0.1:8081\"\n",
			wantErr: "duplicate",
		},
		{
			name:    "non-ASCII key",
			raw:     base + "server:\n  监听地址: \"127.0.0.1:8080\"\n",
			wantErr: "ASCII",
		},
		{
			name:    "explicit null outside schema",
			raw:     base + "server:\n  mcp_path: null\n",
			wantErr: "null",
		},
		{
			name:    "legacy root assets",
			raw:     base + "assets:\n  inbox_dir: /tmp/inbox\n",
			wantErr: "sideload.assets",
		},
		{
			name:    "legacy root subagent",
			raw:     base + "subagent:\n  enabled: false\n",
			wantErr: "sideload.subagent",
		},
		{
			name:    "oversized config",
			raw:     base + strings.Repeat("# a\n", MaxConfigBytes/4+10),
			wantErr: "exceeds maximum",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadBytes([]byte(tc.raw), "yaml")
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("LoadBytes(%s): expected error containing %q, got %v", tc.name, tc.wantErr, err)
			}
		})
	}
}

func TestLoadBytes_StrictJSONAndSchemaExemptions(t *testing.T) {
	// Duplicate key in JSON rejected
	dupJSON := `{"auth":{"local_dev_bypass":true},"workspace":{"root":"/tmp/ws"},"server":{"mcp_path":"/mcp","mcp_path":"/mcp2"}}`
	if _, err := LoadBytes([]byte(dupJSON), "json"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "duplicate") {
		t.Fatalf("expected duplicate JSON key error, got %v", err)
	}

	// Legacy root assets in JSON rejected
	legacyJSON := `{"auth":{"local_dev_bypass":true},"workspace":{"root":"/tmp/ws"},"assets":{"inbox_dir":"/tmp/in"}}`
	if _, err := LoadBytes([]byte(legacyJSON), "json"); err == nil || !strings.Contains(err.Error(), "sideload.assets") {
		t.Fatalf("expected legacy assets error in JSON, got %v", err)
	}

	// Explicit null and large integer precision preserved inside *_schema subtrees (YAML)
	schemaYAML := `
auth:
  local_dev_bypass: true
workspace:
  root: /tmp/ws
sideload:
  custom_api_tools:
    - tool_name: lookup_api
      url: https://api.example.com/v1
      description: Lookup items
      endpoints:
        - name: get_item
          path: /items/{id}
          method: GET
          query_schema:
            type: object
            properties:
              limit:
                type: integer
                maximum: 9007199254740993
              note:
                type: ["string", "null"]
                default: null
`
	plan, err := LoadBytes([]byte(schemaYAML), "yaml")
	if err != nil {
		t.Fatalf("LoadBytes with schema null & big int failed: %v", err)
	}
	sl := plan.Sideload()
	if len(sl.CustomAPITools) != 1 || len(sl.CustomAPITools[0].Endpoints) != 1 {
		t.Fatalf("unexpected custom_api_tools: %+v", sl.CustomAPITools)
	}
	rawSchema := string(sl.CustomAPITools[0].Endpoints[0].QuerySchema)
	if !strings.Contains(rawSchema, "9007199254740993") {
		t.Fatalf("expected exact 64-bit integer precision preserved in query_schema, got %s", rawSchema)
	}
	if !strings.Contains(rawSchema, "null") {
		t.Fatalf("expected null preserved in query_schema, got %s", rawSchema)
	}
}

func TestStringAllowlist_ThreeStatePresenceAndRoundTrip(t *testing.T) {
	// 1. Omitted -> Unrestricted
	omittedYAML := "auth:\n  local_dev_bypass: true\nworkspace:\n  root: /tmp/ws\n"
	plan1, err := LoadBytes([]byte(omittedYAML), "yaml")
	if err != nil {
		t.Fatalf("LoadBytes omitted: %v", err)
	}
	if !plan1.Workspace().AllowedProjects.IsUnrestricted() {
		t.Fatalf("expected omitted workspace.allowed_projects to be Unrestricted, got mode=%d", plan1.Workspace().AllowedProjects.Mode())
	}

	// 2. Explicit [] -> DenyAll
	emptyYAML := "auth:\n  local_dev_bypass: true\nworkspace:\n  root: /tmp/ws\n  allowed_projects: []\n"
	plan2, err := LoadBytes([]byte(emptyYAML), "yaml")
	if err != nil {
		t.Fatalf("LoadBytes empty: %v", err)
	}
	if !plan2.Workspace().AllowedProjects.IsDenyAll() {
		t.Fatalf("expected explicit [] workspace.allowed_projects to be DenyAll, got mode=%d", plan2.Workspace().AllowedProjects.Mode())
	}

	// 3. Explicit non-empty -> Explicit
	explicitYAML := "auth:\n  local_dev_bypass: true\nworkspace:\n  root: /tmp/ws\n  allowed_projects:\n    - github.com/org/repo\n"
	plan3, err := LoadBytes([]byte(explicitYAML), "yaml")
	if err != nil {
		t.Fatalf("LoadBytes explicit: %v", err)
	}
	if !plan3.Workspace().AllowedProjects.IsExplicit() || len(plan3.Workspace().AllowedProjects.Items()) != 1 {
		t.Fatalf("expected Explicit allowlist, got %+v", plan3.Workspace().AllowedProjects)
	}

	// JSON round-trip preserves DenyAll vs Explicit
	b, err := json.Marshal(DenyAllAllowlist())
	if err != nil || string(b) != "[]" {
		t.Fatalf("expected DenyAllAllowlist JSON [], got %q err=%v", string(b), err)
	}
}

func TestRuntimePlan_IsolationFingerprintAndSecrets(t *testing.T) {
	cfg := Default()
	cfg.Workspace.Root = "/tmp/ws"
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.CustomAPITools = []CustomAPIToolConfig{{
		ToolName:         "weather_api",
		URL:              "https://api.weather.example.com",
		Description:      "Weather lookup",
		Timeout:          Duration{Duration: 10 * time.Second},
		MaxRequestBytes:  1024,
		MaxResponseBytes: 4096,
		MaxConcurrent:    2,
		Endpoints: []CustomAPIEndpointConfig{{
			Name:       "current",
			Path:       "/current",
			Method:     "GET",
			HeadersEnv: map[string]string{"Authorization": "WEATHER_TOKEN"},
		}},
	}}

	plan, err := Resolve(cfg)
	if err != nil {
		t.Fatalf("Resolve failed: %v", err)
	}
	// Mutating original cfg must not affect sealed plan.
	cfg.Sideload.CustomAPITools[0].Endpoints[0].HeadersEnv["Authorization"] = "MUTATED"
	if got := plan.Sideload().CustomAPITools[0].Endpoints[0].HeadersEnv["Authorization"]; got != "WEATHER_TOKEN" {
		t.Fatalf("plan was mutated via input cfg: got %q", got)
	}
	// Mutating returned section copy must not affect plan.
	sl := plan.Sideload()
	sl.CustomAPITools[0].Endpoints[0].HeadersEnv["Authorization"] = "MUTATED"
	if got := plan.Sideload().CustomAPITools[0].Endpoints[0].HeadersEnv["Authorization"]; got != "WEATHER_TOKEN" {
		t.Fatalf("plan was mutated via returned section copy: got %q", got)
	}

	secrets := strings.Join(plan.SecretEnvNames(), ",")
	if !strings.Contains(secrets, "WEATHER_TOKEN") {
		t.Fatalf("expected SecretEnvNames to contain WEATHER_TOKEN, got %q", secrets)
	}

	if !plan.ConfiguredEnabled().Contains("weather_api") {
		t.Fatalf("expected weather_api in ConfiguredEnabled, got %v", plan.ConfiguredEnabled().Names())
	}

	defCfg := Default()
	defCfg.Workspace.Root = "/tmp/ws"
	defCfg.Auth.LocalDevBypass = true
	plan2, err := Resolve(defCfg)
	if err != nil {
		t.Fatalf("Resolve(Default) failed: %v", err)
	}
	if plan.Fingerprint() == plan2.Fingerprint() {
		t.Fatal("expected distinct fingerprints for distinct configs")
	}
}

func TestStageA_AuthOriginBypassAndServiceTokenValidation(t *testing.T) {
	// 1. local_dev_bypass + non-empty clients rejected
	cfg := Default()
	cfg.Workspace.Root = "/tmp/ws"
	cfg.Auth.LocalDevBypass = true
	cfg.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
		"dev": DefaultClientConfig(),
	}
	if _, err := Resolve(cfg); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("expected local_dev_bypass + clients error, got %v", err)
	}

	// 2. cloudflare_access without public_origin rejected
	cfg = Default()
	cfg.Workspace.Root = "/tmp/ws"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "cloudflare_access"
	cfg.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
	cfg.Auth.CloudflareAccess.Audience = "aud-123"
	if _, err := Resolve(cfg); err == nil || !strings.Contains(err.Error(), "auth.public_origin") {
		t.Fatalf("expected auth.public_origin required error for cloudflare_access, got %v", err)
	}
	cfg.Auth.PublicOrigin = "https://mcp.example.com"
	if _, err := Resolve(cfg); err != nil {
		t.Fatalf("expected valid cloudflare_access with public_origin, got %v", err)
	}

	// 3. allow_service_token_csrf_bypass without allowed_service_token_ids rejected
	cfg.Auth.CloudflareAccess.AllowServiceTokenCSRFBypass = true
	if _, err := Resolve(cfg); err == nil || !strings.Contains(err.Error(), "allowed_service_token_ids") {
		t.Fatalf("expected allowed_service_token_ids error, got %v", err)
	}
	cfg.Auth.CloudflareAccess.AllowedServiceTokenIDs = []string{"svc-token-1"}
	if _, err := Resolve(cfg); err != nil {
		t.Fatalf("expected valid service token bypass config, got %v", err)
	}

	// 4. auth.public_origin conflicting with auth.oauth.public_url rejected
	cfg = Default()
	cfg.Workspace.Root = "/tmp/ws"
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.PublicOrigin = "https://a.example.com"
	cfg.Auth.OAuth.PublicURL = "https://b.example.com/mcp"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
	if _, err := Resolve(cfg); err == nil || !strings.Contains(err.Error(), "conflicts") {
		t.Fatalf("expected origin conflict error, got %v", err)
	}
}

func TestLoadRejectsRemovedBlenderAndComfyUISideloadKeys(t *testing.T) {
	cases := []struct {
		name string
		ext  string
		body string
		want string
	}{
		{name: "yaml blender", ext: ".yaml", body: "sideload:\n  blender:\n    enabled: true\n", want: `"sideload.blender" is not supported`},
		{name: "yaml comfyui", ext: ".yaml", body: "sideload:\n  comfyui:\n    enabled: true\n", want: `"sideload.comfyui" is not supported`},
		{name: "json blender", ext: ".json", body: `{"sideload":{"blender":{"enabled":true}}}`, want: `"sideload.blender" is not supported`},
		{name: "json comfyui", ext: ".json", body: `{"sideload":{"comfyui":{"enabled":true}}}`, want: `"sideload.comfyui" is not supported`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config"+tc.ext)
			if err := os.WriteFile(path, []byte(tc.body), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "sideload.mcp_servers") {
				t.Fatalf("expected migration error containing %q and sideload.mcp_servers, got %v", tc.want, err)
			}
		})
	}
}

func TestApplyEnvRejectsRemovedBlenderAndComfyUIEnvVars(t *testing.T) {
	for _, key := range []string{"WORKSPACE_MCP_BLENDER_ENDPOINT", "WORKSPACE_MCP_COMFYUI_URL"} {
		t.Run(key, func(t *testing.T) {
			cfg := Default()
			err := ApplyEnv(cfg, func(k string) (string, bool) {
				if k == key {
					return "http://127.0.0.1:8765", true
				}
				return "", false
			})
			if err == nil || !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), "sideload.mcp_servers") {
				t.Fatalf("expected migration error for %s pointing to sideload.mcp_servers, got %v", key, err)
			}
		})
	}

	t.Run("production LoadBytes path", func(t *testing.T) {
		t.Setenv("WORKSPACE_MCP_BLENDER_ENDPOINT", "http://127.0.0.1:8765")
		_, err := LoadBytes([]byte("auth:\n  local_dev_bypass: true\nworkspace:\n  root: /tmp/ws\n"), "yaml")
		if err == nil || !strings.Contains(err.Error(), "WORKSPACE_MCP_BLENDER_ENDPOINT") || !strings.Contains(err.Error(), "sideload.mcp_servers") {
			t.Fatalf("expected LoadBytes migration error for WORKSPACE_MCP_BLENDER_ENDPOINT, got %v", err)
		}
	})
}
