package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBGWaitTimeoutConfigDefaultsAndValidation(t *testing.T) {
	cfg := Default()
	if cfg.Execution.DefaultBGWaitTimeout.Duration != 25*time.Second {
		t.Fatalf("expected default_bg_wait_timeout=25s, got %v", cfg.Execution.DefaultBGWaitTimeout.Duration)
	}
	if cfg.Execution.MaxBGWaitTimeout.Duration != 60*time.Second {
		t.Fatalf("expected max_bg_wait_timeout=60s, got %v", cfg.Execution.MaxBGWaitTimeout.Duration)
	}
	if cfg.Execution.BGWaitProgressInterval.Duration != 5*time.Second {
		t.Fatalf("expected bg_wait_progress_interval=5s, got %v", cfg.Execution.BGWaitProgressInterval.Duration)
	}

	validBase := func() *Config {
		c := Default()
		c.Workspace.Root = t.TempDir()
		c.Auth.LocalDevBypass = true
		return c
	}

	c := validBase()
	c.Execution.DefaultBGWaitTimeout = Duration{Duration: 90 * time.Second}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 60 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "default_bg_wait_timeout") {
		t.Fatalf("expected error when default_bg_wait_timeout > max_bg_wait_timeout, got: %v", err)
	}

	c = validBase()
	c.Execution.ControlCLI.ForgeWorkflow.ExemptPrefixes = []string{""}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "exempt_prefixes") {
		t.Fatalf("expected blank forge_workflow.exempt_prefixes entry to be rejected, got: %v", err)
	}

	c = validBase()
	c.Execution.ControlCLI.ForgeWorkflow.ExemptPrefixes = []string{"hotfix/\n"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "exempt_prefixes") {
		t.Fatalf("expected CRLF forge_workflow.exempt_prefixes entry to be rejected, got: %v", err)
	}

	c = validBase()
	c.Execution.DefaultBGWaitTimeout = Duration{Duration: 0}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "bg wait timeouts must be positive") {
		t.Fatalf("expected error when default_bg_wait_timeout <= 0, got: %v", err)
	}

	c = Default()
	c.Workspace.Root = t.TempDir()
	c.Auth.Mode = "oauth"
	c.Auth.OAuth.Provider = "builtin"
	c.Auth.OAuth.PublicURL = "https://mcp.example.com"
	c.Auth.OAuth.Builtin.AdminPasswordEnv = "ADMIN_PW"
	c.Auth.OAuth.Builtin.SigningSecretEnv = "SIGN_SEC"
	c.Auth.OAuth.Builtin.Clients = map[string]BuiltinOAuthClientConfig{
		"client-a": {
			ClientSecretEnv:     "CLIENT_A_SECRET",
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			Role:                "developer",
			MaxBGWaitTimeout:    Duration{Duration: -5 * time.Second},
		},
	}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "max_bg_wait_timeout cannot be negative") {
		t.Fatalf("expected negative per-client max_bg_wait_timeout error, got: %v", err)
	}

	c.Auth.OAuth.Builtin.Clients["client-a"] = BuiltinOAuthClientConfig{
		ClientSecretEnv:     "CLIENT_A_SECRET",
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Role:                "developer",
		MaxBGWaitTimeout:    Duration{Duration: 15 * time.Second},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected valid per-client max_bg_wait_timeout to pass, got: %v", err)
	}

	// Global max_bg_wait_timeout must leave at least 1s margin below positive server.write_timeout.
	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: 60 * time.Second}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 60 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "server.write_timeout") {
		t.Fatalf("expected error when max_bg_wait_timeout >= server.write_timeout, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: 60 * time.Second}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 59*time.Second + 900*time.Millisecond}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "server.write_timeout") {
		t.Fatalf("expected error when max_bg_wait_timeout leaves less than 1s margin below server.write_timeout, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: 60 * time.Second}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 59 * time.Second}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected max_bg_wait_timeout with 1s margin below server.write_timeout to pass, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: time.Second}
	c.Execution.DefaultBGWaitTimeout = Duration{Duration: 500 * time.Millisecond}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 999 * time.Millisecond}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "server.write_timeout") {
		t.Fatalf("expected explicit 999ms max_bg_wait_timeout with 1s write_timeout to fail, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: time.Second}
	c.Execution.DefaultBGWaitTimeout = Duration{Duration: 500 * time.Millisecond}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 500 * time.Millisecond}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected explicit 500ms max_bg_wait_timeout with 1s write_timeout to pass, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: 60 * time.Second}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 90 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "server.write_timeout") {
		t.Fatalf("expected error when max_bg_wait_timeout > server.write_timeout, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: 0}
	c.Execution.MaxBGWaitTimeout = Duration{Duration: 180 * time.Second}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected max_bg_wait_timeout allowed when server.write_timeout is disabled (0), got: %v", err)
	}

	c = validBase()
	c.Execution.BGWaitProgressInterval = Duration{Duration: 0}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "bg_wait_progress_interval") {
		t.Fatalf("expected error when bg_wait_progress_interval <= 0, got: %v", err)
	}

	c = validBase()
	c.Execution.BGWaitProgressInterval = Duration{Duration: -1 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "bg_wait_progress_interval") {
		t.Fatalf("expected error when bg_wait_progress_interval < 0, got: %v", err)
	}
}

func TestBGWaitTimeoutConfigYAMLLoad(t *testing.T) {
	dir := t.TempDir()
	wsRoot := filepath.Join(dir, "ws")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := `
server:
  write_timeout: "90s"
workspace:
  root: "` + wsRoot + `"
auth:
  mode: "oauth"
  oauth:
    provider: "builtin"
    public_url: "https://mcp.example.com"
    builtin:
      admin_password_env: "ADMIN_PW"
      signing_secret_env: "SIGN_SEC"
      clients:
        gemini-web:
          client_secret_env: "GEMINI_SEC"
          allowed_redirect_uris:
            - "https://client.example.com/cb"
          role: "developer"
          max_bg_wait_timeout: "15s"
execution:
  default_bg_wait_timeout: "20s"
  max_bg_wait_timeout: "45s"
  bg_wait_progress_interval: "3s"
`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Execution.DefaultBGWaitTimeout.Duration != 20*time.Second ||
		cfg.Execution.MaxBGWaitTimeout.Duration != 45*time.Second ||
		cfg.Execution.BGWaitProgressInterval.Duration != 3*time.Second ||
		cfg.Auth.OAuth.Builtin.Clients["gemini-web"].MaxBGWaitTimeout.Duration != 15*time.Second {
		t.Fatalf("unexpected loaded bg wait timeouts: default=%v max=%v interval=%v client=%v",
			cfg.Execution.DefaultBGWaitTimeout.Duration,
			cfg.Execution.MaxBGWaitTimeout.Duration,
			cfg.Execution.BGWaitProgressInterval.Duration,
			cfg.Auth.OAuth.Builtin.Clients["gemini-web"].MaxBGWaitTimeout.Duration)
	}
}

func TestBGWaitTimeoutLegacyWriteTimeoutCompatibility(t *testing.T) {
	dir := t.TempDir()
	wsRoot := filepath.Join(dir, "ws")
	if err := os.MkdirAll(wsRoot, 0o755); err != nil {
		t.Fatal(err)
	}

	// Legacy config with server.write_timeout=45s and no explicit bg_wait keys:
	// derived max_bg_wait_timeout clamps to 44s while default stays 25s.
	p45 := filepath.Join(dir, "legacy45.yaml")
	raw45 := `
server:
  write_timeout: "45s"
workspace:
  root: "` + wsRoot + `"
auth:
  local_dev_bypass: true
`
	if err := os.WriteFile(p45, []byte(raw45), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg45, err := Load(p45)
	if err != nil {
		t.Fatalf("expected legacy 45s write_timeout config to load, got: %v", err)
	}
	if cfg45.Execution.MaxBGWaitTimeout.Duration != 44*time.Second || cfg45.Execution.DefaultBGWaitTimeout.Duration != 25*time.Second {
		t.Fatalf("unexpected clamped timeouts for 45s write_timeout: default=%v max=%v", cfg45.Execution.DefaultBGWaitTimeout.Duration, cfg45.Execution.MaxBGWaitTimeout.Duration)
	}

	// Legacy config with server.write_timeout=15s: both max and default clamp to 14s.
	p15 := filepath.Join(dir, "legacy15.yaml")
	raw15 := strings.ReplaceAll(raw45, `"45s"`, `"15s"`)
	if err := os.WriteFile(p15, []byte(raw15), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg15, err := Load(p15)
	if err != nil {
		t.Fatalf("expected legacy 15s write_timeout config to load, got: %v", err)
	}
	if cfg15.Execution.MaxBGWaitTimeout.Duration != 14*time.Second || cfg15.Execution.DefaultBGWaitTimeout.Duration != 14*time.Second {
		t.Fatalf("unexpected clamped timeouts for 15s write_timeout: default=%v max=%v", cfg15.Execution.DefaultBGWaitTimeout.Duration, cfg15.Execution.MaxBGWaitTimeout.Duration)
	}

	// Explicit misconfiguration (max_bg_wait_timeout >= write_timeout) must still fail closed.
	pExplicit := filepath.Join(dir, "explicit-bad.yaml")
	rawExplicit := `
server:
  write_timeout: "45s"
workspace:
  root: "` + wsRoot + `"
auth:
  local_dev_bypass: true
execution:
  max_bg_wait_timeout: "60s"
`
	if err := os.WriteFile(pExplicit, []byte(rawExplicit), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(pExplicit); err == nil || !strings.Contains(err.Error(), "server.write_timeout") {
		t.Fatalf("expected explicit max_bg_wait_timeout >= write_timeout to fail closed, got: %v", err)
	}

	// Setting only max_bg_wait_timeout below the 25s default (with normal or disabled write_timeout)
	// must automatically clamp the omitted default_bg_wait_timeout instead of failing validation.
	pMaxOnly := filepath.Join(dir, "max-only.yaml")
	rawMaxOnly := `
server:
  write_timeout: "0s"
workspace:
  root: "` + wsRoot + `"
auth:
  local_dev_bypass: true
execution:
  max_bg_wait_timeout: "15s"
`
	if err := os.WriteFile(pMaxOnly, []byte(rawMaxOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgMaxOnly, err := Load(pMaxOnly)
	if err != nil {
		t.Fatalf("expected max_bg_wait_timeout-only config to load, got: %v", err)
	}
	if cfgMaxOnly.Execution.MaxBGWaitTimeout.Duration != 15*time.Second ||
		cfgMaxOnly.Execution.DefaultBGWaitTimeout.Duration != 15*time.Second {
		t.Fatalf("expected derived default_bg_wait_timeout clamped to 15s, got default=%v max=%v",
			cfgMaxOnly.Execution.DefaultBGWaitTimeout.Duration, cfgMaxOnly.Execution.MaxBGWaitTimeout.Duration)
	}

	// Legacy config with server.write_timeout=1s (<= 1s margin) clamps to 500ms and still loads.
	p1s := filepath.Join(dir, "legacy1s.yaml")
	raw1s := `
server:
  write_timeout: "1s"
workspace:
  root: "` + wsRoot + `"
auth:
  local_dev_bypass: true
`
	if err := os.WriteFile(p1s, []byte(raw1s), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg1s, err := Load(p1s)
	if err != nil {
		t.Fatalf("expected legacy 1s write_timeout config to load, got: %v", err)
	}
	if cfg1s.Execution.MaxBGWaitTimeout.Duration != 500*time.Millisecond ||
		cfg1s.Execution.DefaultBGWaitTimeout.Duration != 500*time.Millisecond {
		t.Fatalf("unexpected clamped timeouts for 1s write_timeout: default=%v max=%v",
			cfg1s.Execution.DefaultBGWaitTimeout.Duration, cfg1s.Execution.MaxBGWaitTimeout.Duration)
	}

	// Mixed-case JSON config with explicit Max_BG_Wait_Timeout >= write_timeout must still fail closed.
	pJSON := filepath.Join(dir, "mixed-case.json")
	rawJSON := `{"Server":{"Write_Timeout":"45s"},"Workspace":{"Root":` + `"` + strings.ReplaceAll(wsRoot, `\`, `\\`) + `"` + `},"Auth":{"Local_Dev_Bypass":true},"Execution":{"Max_BG_Wait_Timeout":"60s"}}`
	if err := os.WriteFile(pJSON, []byte(rawJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(pJSON); err == nil || !strings.Contains(err.Error(), "server.write_timeout") {
		t.Fatalf("expected mixed-case JSON explicit Max_BG_Wait_Timeout >= write_timeout to fail closed, got: %v", err)
	}
}
