package config

import (
	"encoding/json"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestStringAllowlist_StandaloneUnrestrictedMarshalFailsClosed(t *testing.T) {
	u := UnrestrictedAllowlist()
	if _, err := json.Marshal(u); err == nil {
		t.Fatal("expected standalone json.Marshal(UnrestrictedAllowlist) to return error")
	}
	if _, err := yaml.Marshal(u); err == nil {
		t.Fatal("expected standalone yaml.Marshal(UnrestrictedAllowlist) to return error")
	}

	type holder struct {
		Allowed StringAllowlist `yaml:"allowed,omitempty" json:"allowed,omitzero"`
	}
	b, err := json.Marshal(holder{Allowed: u})
	if err != nil {
		t.Fatalf("json.Marshal(holder with omitzero): %v", err)
	}
	if string(b) != "{}" {
		t.Fatalf("expected omitted key {}, got %s", string(b))
	}
}

func TestNilRuntimePlanWorkspaceFailsClosed(t *testing.T) {
	var nilPlan *RuntimePlan
	ws := nilPlan.Workspace()
	if !ws.AllowedProjects.IsDenyAll() {
		t.Fatalf("expected nil RuntimePlan.Workspace().AllowedProjects to be DenyAll, got %v", ws.AllowedProjects.Mode())
	}
}

func TestLoadBytes_CaseVariantDuplicateAndBGWaitMeta(t *testing.T) {
	root := t.TempDir()
	dupYAML := []byte("workspace:\n  root: " + root + "\nauth:\n  local_dev_bypass: true\nexecution:\n  max_bg_wait_timeout: 30s\nExecution:\n  default_bg_wait_timeout: 10s\n")
	if _, err := LoadBytes(dupYAML, "yaml"); err == nil {
		t.Fatal("expected case-variant duplicate section execution/Execution to be rejected")
	}

	overYAML := []byte("workspace:\n  root: " + root + "\nauth:\n  local_dev_bypass: true\nExecution:\n  max_bg_timeout: 10s\n  Max_BG_Wait_Timeout: 30s\n")
	if _, err := LoadBytes(overYAML, "yaml"); err == nil {
		t.Fatal("expected over-limit Execution.Max_BG_Wait_Timeout to fail validation instead of clamping")
	}
}

func TestLoadBytes_YAMLFloatNormalization(t *testing.T) {
	root := t.TempDir()
	yamlDoc := []byte(`
workspace:
  root: ` + root + `
auth:
  local_dev_bypass: true
sideload:
  custom_api_tools:
    - tool_name: "demo_api"
      description: "demo tool"
      url: "https://api.example.com"
      endpoints:
        - name: "run"
          path: "/v1/run"
          method: "POST"
          body_schema:
            type: object
            properties:
              weight:
                type: number
                minimum: 1.
                maximum: 1.e2
`)
	plan, err := LoadBytes(yamlDoc, "yaml")
	if err != nil {
		t.Fatalf("expected valid YAML float forms (1., 1.e2) to parse cleanly, got: %v", err)
	}
	if plan == nil || plan.Config() == nil {
		t.Fatal("expected non-nil plan and plan.Config()")
	}
}

func TestLoadBytes_UserKeyedMapsPreserveCaseDistinctKeys(t *testing.T) {
	root := t.TempDir()
	yamlDoc := []byte(`
workspace:
  root: ` + root + `
  host_aliases:
    GitHub: "github.com"
    github: "github.com"
auth:
  local_dev_bypass: true
runtime:
  project_overrides:
    github.com/Org/RepoA:
      mode: direct
    github.com/Org/repoa:
      mode: direct
credentials:
  git:
    hosts:
      GitHostA.Example:
        user_name: "u1"
      githostb.example:
        user_name: "u2"
`)
	plan, err := LoadBytes(yamlDoc, "yaml")
	if err != nil {
		t.Fatalf("expected case-distinct keys in user-keyed maps to succeed, got: %v", err)
	}
	if len(plan.Runtime().ProjectOverrides) != 2 {
		t.Fatalf("expected 2 project_overrides entries, got %d", len(plan.Runtime().ProjectOverrides))
	}
	if len(plan.Workspace().HostAliases) != 2 {
		t.Fatalf("expected 2 host_aliases entries, got %d", len(plan.Workspace().HostAliases))
	}
	if len(plan.Credentials().Git.Hosts) != 2 {
		t.Fatalf("expected 2 credentials.git.hosts entries, got %d", len(plan.Credentials().Git.Hosts))
	}
	// credentials.git.hosts with case-variant hostnames should pass the loader and hit Stage A's
	// domain-specific host-normalization check rather than a generic loader duplicate-key error.
	dupHostYAML := []byte("workspace:\n  root: " + root + "\nauth:\n  local_dev_bypass: true\ncredentials:\n  git:\n    hosts:\n      GitHost.Example:\n        user_name: u1\n      githost.example:\n        user_name: u2\n")
	if _, err := LoadBytes(dupHostYAML, "yaml"); err == nil || !strings.Contains(err.Error(), "case-insensitive normalization") {
		t.Fatalf("expected Stage A host-normalization error, got: %v", err)
	}
}

func TestR5_YAMLMarshalDefaultConfigAndClientOmitsUnrestrictedAllowlists(t *testing.T) {
	cfg := Default()
	rawCfg, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("yaml.Marshal(Default()) failed: %v", err)
	}
	if strings.Contains(string(rawCfg), "allowed_projects:") {
		t.Fatalf("expected unrestricted workspace.allowed_projects to be omitted in YAML, got:\n%s", string(rawCfg))
	}

	client := DefaultClientConfig()
	rawClient, err := yaml.Marshal(client)
	if err != nil {
		t.Fatalf("yaml.Marshal(DefaultClientConfig()) failed: %v", err)
	}
	for _, key := range []string{"allowed_tools:", "sideload_allowed_tools:", "allowed_projects:"} {
		if strings.Contains(string(rawClient), key) {
			t.Fatalf("expected unrestricted %s to be omitted in YAML, got:\n%s", key, string(rawClient))
		}
	}

	client.AllowedTools = DenyAllAllowlist()
	client.AllowedProjects = AllowlistFromSlice([]string{"github.com/org/repo"})
	rawRestricted, err := yaml.Marshal(client)
	if err != nil {
		t.Fatalf("yaml.Marshal(restricted client) failed: %v", err)
	}
	if !strings.Contains(string(rawRestricted), "allowed_tools: []") || !strings.Contains(string(rawRestricted), "allowed_projects:") {
		t.Fatalf("expected explicit/deny-all YAML keys in marshaled client, got:\n%s", string(rawRestricted))
	}
}

func TestR5_UnmarshalJSONRejectsNullClientAndCustomAPITool(t *testing.T) {
	var clients map[string]BuiltinOAuthClientConfig
	if err := json.Unmarshal([]byte(`{"c": null}`), &clients); err == nil {
		t.Fatal("expected json.Unmarshal to reject null BuiltinOAuthClientConfig entry")
	}

	var tools []CustomAPIToolConfig
	if err := json.Unmarshal([]byte(`[null]`), &tools); err == nil {
		t.Fatal("expected json.Unmarshal to reject null CustomAPIToolConfig entry")
	}
}

func TestR6_LocalDevBypassRejectsConflictingPublicOriginAndOAuthPublicURL(t *testing.T) {
	cfg := Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Auth.PublicOrigin = "https://origin-a.example.com"
	cfg.Auth.OAuth.PublicURL = "https://origin-b.example.com"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "conflicts with auth.oauth.public_url origin") {
		t.Fatalf("expected conflict error in local_dev_bypass mode, got: %v", err)
	}
}

func TestR6_PreviewRedisWithOnlyAuthPublicOriginValidates(t *testing.T) {
	t.Setenv("TEST_PREVIEW_SIGNING_SECRET", "0123456789abcdef0123456789abcdef")
	cfg := Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Auth.PublicOrigin = "https://preview-only.example.com"
	cfg.Preview.RedisURL = "redis://127.0.0.1:6379/0"
	cfg.Preview.SigningSecretEnv = "TEST_PREVIEW_SIGNING_SECRET"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected preview.redis_url with auth.public_origin only to validate, got: %v", err)
	}
}

func TestR7_LocalDevBypassRejectsConflictingOAuthAndPreviewOrigin(t *testing.T) {
	cfg := Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Auth.OAuth.PublicURL = "https://oauth-a.example.com"
	cfg.Preview.PublicURL = "https://preview-b.example.com"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "conflicts with auth origin") {
		t.Fatalf("expected preview/auth origin conflict in local_dev_bypass mode, got: %v", err)
	}
}

func TestR7_CloudflareTeamDomainUsesStrictHTTPSOrigin(t *testing.T) {
	badDomains := []string{
		"http://team.cloudflareaccess.com",
		"https://:443",
		"https://team.cloudflareaccess.com:",
		"https://team.cloudflareaccess.com:70000",
		"https://*.cloudflareaccess.com",
		"https://team%3f.cloudflareaccess.com",
		"https://team.cloudflareaccess.com/path",
	}
	for _, d := range badDomains {
		cf := CloudflareAccessConfig{TeamDomain: d, Audience: "aud-123"}
		if err := validateCloudflareAccessConfig(cf); err == nil {
			t.Errorf("expected validateCloudflareAccessConfig to reject %q", d)
		}
	}
}

func TestR8_CloudflareTeamDomainRejectsNonCanonicalOrigin(t *testing.T) {
	for _, d := range []string{
		"https://TEAM.cloudflareaccess.com",
		"https://team.cloudflareaccess.com:443",
		"https://team.cloudflareaccess.com.",
		" https://team.cloudflareaccess.com ",
	} {
		cf := CloudflareAccessConfig{TeamDomain: d, Audience: "aud-123"}
		if err := validateCloudflareAccessConfig(cf); err == nil {
			t.Errorf("expected non-canonical team_domain %q to be rejected", d)
		}
	}
}

func TestR8_SideloadValidationHardening(t *testing.T) {
	// 1. FTP_PROXY must be rejected in sideload.blender.allowed_env.
	if err := validateBlenderAllowedEnv("ftp_proxy"); err == nil {
		t.Fatal("expected validateBlenderAllowedEnv to reject ftp_proxy")
	}

	// 2. Leading/trailing whitespace or CR/LF in blender auth_header/endpoint and comfyui url must fail closed.
	cfg := Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.Blender.AuthTokenEnv = "BLENDER_TOKEN"
	cfg.Sideload.Blender.AuthHeader = "Authorization\n"
	if err := validateBlenderConfig(cfg.Sideload.Blender, cfg.Execution, cfg.Workspace.Root, cfg.Sideload.Assets); err == nil {
		t.Fatal("expected trailing newline in blender.auth_header to be rejected")
	}
	cfg.Sideload.Blender.AuthHeader = ""
	cfg.Sideload.Blender.AuthTokenEnv = ""
	cfg.Sideload.Blender.Endpoint = "https://blender.example.com\r\n"
	if err := validateBlenderConfig(cfg.Sideload.Blender, cfg.Execution, cfg.Workspace.Root, cfg.Sideload.Assets); err == nil {
		t.Fatal("expected trailing CRLF in blender.endpoint to be rejected")
	}

	cfg.Sideload.ComfyUI.URL = " https://comfy.example.com "
	cfg.Sideload.ComfyUI.WorkflowsDir = t.TempDir()
	if err := validateComfyUIConfig(cfg.Sideload.ComfyUI, cfg.Execution, cfg.Workspace.Root, cfg.Sideload.Assets); err == nil {
		t.Fatal("expected padded comfyui.url to be rejected")
	}

	// 3. Disabled custom_api_tools must still enforce timeout + 1s <= server.write_timeout.
	disabled := false
	tool := DefaultCustomAPITool()
	tool.ToolName = "custom_disabled_timeout"
	tool.Enabled = &disabled
	tool.URL = "https://api.example.com"
	tool.Timeout = Duration{Duration: 2 * cfg.Server.WriteTimeout.Duration}
	tool.Endpoints = []CustomAPIEndpointConfig{{Name: "ping", Method: "GET", Path: "/ping"}}
	if _, _, err := validateCustomAPITools([]CustomAPIToolConfig{tool}, cfg.Server); err == nil {
		t.Fatal("expected disabled custom_api_tool violating write_timeout to be rejected")
	}
}
