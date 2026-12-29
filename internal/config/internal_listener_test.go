package config

import (
	"slices"
	"strings"
	"testing"
)

func basePublicOAuthConfig(t *testing.T) *Config {
	t.Helper()
	cfg := Default()
	cfg.Workspace.Root = t.TempDir()
	cfg.Auth.LocalDevBypass = false
	cfg.Auth.Mode = "oauth"
	cfg.Auth.OAuth.Provider = "builtin"
	cfg.Auth.OAuth.PublicURL = "https://mcp.example.com"
	cfg.Auth.OAuth.Builtin.AllowedRedirectURIs = []string{"https://client.example.com/cb"}
	return cfg
}

func TestValidateInternalListenerConfig(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected default disabled internal listener to validate, got: %v", err)
		}
	})

	t.Run("loopback bearer valid", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr:     "127.0.0.1:8081",
			AuthMode:       "bearer",
			BearerTokenEnv: "INTERNAL_MCP_TOKEN",
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected loopback bearer config to validate, got: %v", err)
		}
		if !slices.Contains(cfg.SecretEnvNames(), "INTERNAL_MCP_TOKEN") {
			t.Fatalf("expected SecretEnvNames to include INTERNAL_MCP_TOKEN")
		}
	})

	t.Run("loopback bypass valid and non-loopback private/CGNAT requires bearer", func(t *testing.T) {
		for _, addr := range []string{"127.0.0.1:8081", "127.0.0.2:8081", "[::1]:8081", "localhost:8081"} {
			cfg := basePublicOAuthConfig(t)
			cfg.Server.InternalListener = InternalListenerConfig{
				ListenAddr: addr,
				AuthMode:   "bypass",
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("expected loopback %q bypass config to validate, got: %v", addr, err)
			}
		}
		for _, addr := range []string{"192.168.1.10:8081", "10.0.0.5:8081", "[fd00::1]:8081", "100.64.0.1:8081"} {
			cfgBypass := basePublicOAuthConfig(t)
			cfgBypass.Server.InternalListener = InternalListenerConfig{
				ListenAddr: addr,
				AuthMode:   "bypass",
			}
			if err := cfgBypass.Validate(); err == nil || !strings.Contains(err.Error(), "only allowed on loopback") {
				t.Fatalf("expected non-loopback %q bypass config to be rejected, got: %v", addr, err)
			}
			cfgBearer := basePublicOAuthConfig(t)
			cfgBearer.Server.InternalListener = InternalListenerConfig{
				ListenAddr:     addr,
				AuthMode:       "bearer",
				BearerTokenEnv: "INTERNAL_MCP_TOKEN",
			}
			if err := cfgBearer.Validate(); err != nil {
				t.Fatalf("expected non-loopback %q bearer config to validate, got: %v", addr, err)
			}
		}
	})

	t.Run("rejects wildcard bind without explicit opt-in", func(t *testing.T) {
		for _, addr := range []string{"0.0.0.0:8081", "[::]:8081"} {
			cfg := basePublicOAuthConfig(t)
			cfg.Server.InternalListener = InternalListenerConfig{
				ListenAddr:     addr,
				AuthMode:       "bearer",
				BearerTokenEnv: "INTERNAL_MCP_TOKEN",
			}
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "wildcard bind") {
				t.Fatalf("expected wildcard bind error for %q (bearer), got: %v", addr, err)
			}
		}
	})

	t.Run("allows wildcard bind only with bearer and explicit opt-in", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr:        "0.0.0.0:8081",
			AuthMode:          "bearer",
			BearerTokenEnv:    "INTERNAL_MCP_TOKEN",
			AllowWildcardBind: true,
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected explicit allow_wildcard_bind with bearer to validate, got: %v", err)
		}
		cfgBypass := basePublicOAuthConfig(t)
		cfgBypass.Server.InternalListener = InternalListenerConfig{
			ListenAddr:        "0.0.0.0:8081",
			AuthMode:          "bypass",
			AllowWildcardBind: true,
		}
		if err := cfgBypass.Validate(); err == nil || !strings.Contains(err.Error(), "only allowed on loopback") {
			t.Fatalf("expected wildcard bypass to be rejected even with allow_wildcard_bind=true, got: %v", err)
		}
	})

	t.Run("rejects public IP and arbitrary hostname", func(t *testing.T) {
		for _, addr := range []string{"8.8.8.8:8081", "203.0.113.10:8081", "mcp.example.com:8081", ":8081"} {
			cfg := basePublicOAuthConfig(t)
			cfg.Server.InternalListener = InternalListenerConfig{
				ListenAddr:     addr,
				AuthMode:       "bearer",
				BearerTokenEnv: "INTERNAL_MCP_TOKEN",
			}
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for public/non-local bind %q", addr)
			}
		}
	})

	t.Run("rejects same port as primary listener", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Server.ListenAddr = "127.0.0.1:8080"
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr: "192.168.1.10:8080",
			AuthMode:   "bypass",
		}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "must be distinct from primary") {
			t.Fatalf("expected distinct-port error, got: %v", err)
		}
	})

	t.Run("rejects bearer mode without bearer_token_env", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr: "127.0.0.1:8081",
			AuthMode:   "bearer",
		}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "bearer_token_env is required") {
			t.Fatalf("expected bearer_token_env required error, got: %v", err)
		}
	})

	t.Run("rejects invalid auth_mode and allowed_origins", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr: "127.0.0.1:8081",
			AuthMode:   "none",
		}
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected invalid auth_mode error")
		}

		cfg2 := basePublicOAuthConfig(t)
		cfg2.Server.InternalListener = InternalListenerConfig{
			ListenAddr:     "127.0.0.1:8081",
			AuthMode:       "bypass",
			AllowedOrigins: []string{"http://127.0.0.1:8081/path"},
		}
		if err := cfg2.Validate(); err == nil {
			t.Fatalf("expected invalid allowed_origins error")
		}
	})

	t.Run("accepts private IP http allowed_origins and rejects public http or non-canonical ports", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr:        "0.0.0.0:8081",
			AuthMode:          "bearer",
			BearerTokenEnv:    "INTERNAL_MCP_TOKEN",
			AllowWildcardBind: true,
			AllowedOrigins:    []string{"http://192.168.1.20:3000", "http://[fd00::1]:3000", "http://100.64.0.5:3000", "https://studio.local:3000"},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected private IP http allowed_origins to validate, got: %v", err)
		}

		for _, badOrigin := range []string{"http://203.0.113.5:3000", "http://studio.local:3000"} {
			cfgBad := basePublicOAuthConfig(t)
			cfgBad.Server.InternalListener = InternalListenerConfig{
				ListenAddr:     "127.0.0.1:8081",
				AuthMode:       "bypass",
				AllowedOrigins: []string{badOrigin},
			}
			if err := cfgBad.Validate(); err == nil {
				t.Fatalf("expected bad internal allowed_origin %q to be rejected", badOrigin)
			}
		}

		for _, badAddr := range []string{"127.0.0.1:+8080", "127.0.0.1:08080", "127.0.0.1:0"} {
			cfgPort := basePublicOAuthConfig(t)
			cfgPort.Server.InternalListener = InternalListenerConfig{ListenAddr: badAddr, AuthMode: "bypass"}
			if err := cfgPort.Validate(); err == nil {
				t.Fatalf("expected non-canonical port %q to be rejected", badAddr)
			}
		}
	})

	t.Run("multi-client RBAC requires matching client_id", func(t *testing.T) {
		cfg := basePublicOAuthConfig(t)
		cfg.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
			"dev-client": {
				Role: "developer",
			},
		}
		cfg.Server.InternalListener = InternalListenerConfig{
			ListenAddr: "127.0.0.1:8081",
			AuthMode:   "bypass",
		}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "client_id is required") {
			t.Fatalf("expected missing client_id error, got: %v", err)
		}

		cfg.Server.InternalListener.ClientID = "unknown-client"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "does not match") {
			t.Fatalf("expected unknown client_id error, got: %v", err)
		}

		cfg.Server.InternalListener.ClientID = "dev-client"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected matching client_id to validate, got: %v", err)
		}
	})
}

func TestApplyEnvInternalListenerOverrides(t *testing.T) {
	cfg := Default()
	env := map[string]string{
		"WORKSPACE_MCP_INTERNAL_LISTEN_ADDR":         "127.0.0.1:8081",
		"WORKSPACE_MCP_INTERNAL_AUTH_MODE":           "bearer",
		"WORKSPACE_MCP_INTERNAL_BEARER_TOKEN_ENV":    "MY_INTERNAL_TOKEN",
		"WORKSPACE_MCP_INTERNAL_CLIENT_ID":           "local-dev",
		"WORKSPACE_MCP_INTERNAL_ALLOWED_HOSTS":       "127.0.0.1:8081,localhost:8081",
		"WORKSPACE_MCP_INTERNAL_ALLOWED_ORIGINS":     "http://127.0.0.1:8081,http://localhost:8081",
		"WORKSPACE_MCP_INTERNAL_ALLOW_WILDCARD_BIND": "true",
	}
	if err := ApplyEnv(cfg, func(k string) (string, bool) { v, ok := env[k]; return v, ok }); err != nil {
		t.Fatalf("ApplyEnv failed: %v", err)
	}
	il := cfg.Server.InternalListener
	if il.ListenAddr != "127.0.0.1:8081" || il.AuthMode != "bearer" || il.BearerTokenEnv != "MY_INTERNAL_TOKEN" || il.ClientID != "local-dev" || !il.AllowWildcardBind {
		t.Fatalf("unexpected internal listener env override: %+v", il)
	}
	if len(il.AllowedHosts) != 2 || len(il.AllowedOrigins) != 2 {
		t.Fatalf("expected 2 allowed hosts and 2 allowed origins, got hosts=%v origins=%v", il.AllowedHosts, il.AllowedOrigins)
	}
}
