package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestR17ValidateBuiltinOAuthStateFile(t *testing.T) {
	wsRoot := filepath.Join(t.TempDir(), "workspaces")

	makeCfg := func(stateFile string) *Config {
		cfg := Default()
		cfg.Workspace.Root = wsRoot
		cfg.Auth.Mode = "oauth"
		cfg.Auth.OAuth.Provider = "builtin"
		cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
		cfg.Auth.OAuth.Builtin.AdminPasswordEnv = "WORKSPACE_MCP_ADMIN_PASSWORD"
		cfg.Auth.OAuth.Builtin.ClientID = "test-client"
		cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
		cfg.Auth.OAuth.Builtin.StateFile = stateFile
		return cfg
	}

	t.Run("rejects relative state_file", func(t *testing.T) {
		err := makeCfg("oauth-state.json").Validate()
		if err == nil || !strings.Contains(err.Error(), "must be an absolute path") {
			t.Fatalf("expected absolute path error, got: %v", err)
		}
	})

	t.Run("rejects state_file inside workspace.root", func(t *testing.T) {
		err := makeCfg(filepath.Join(wsRoot, "github.com", "org", "repo", "oauth-state.json")).Validate()
		if err == nil || !strings.Contains(err.Error(), "must not overlap workspace.root") {
			t.Fatalf("expected workspace overlap error, got: %v", err)
		}
	})

	t.Run("rejects state_file equal to workspace.root", func(t *testing.T) {
		err := makeCfg(wsRoot).Validate()
		if err == nil || !strings.Contains(err.Error(), "must not overlap workspace.root") {
			t.Fatalf("expected workspace overlap error, got: %v", err)
		}
	})

	t.Run("accepts absolute disjoint state_file", func(t *testing.T) {
		disjoint := filepath.Join(t.TempDir(), "state", "oauth-state.json")
		if err := makeCfg(disjoint).Validate(); err != nil {
			t.Fatalf("expected valid config, got: %v", err)
		}
	})
}
