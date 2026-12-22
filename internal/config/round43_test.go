package config

import (
	"strings"
	"testing"
	"time"
)

func TestValidateRejectsWhitespacePaddedMapKeys(t *testing.T) {
	cfg := BuiltinOAuthConfig{
		AdminPasswordEnv:    "ADMIN_PASS",
		SigningSecretEnv:    "SIGN_SECRET",
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		AccessTokenTTL:      Duration{Duration: time.Hour},
		RefreshTokenTTL:     Duration{Duration: 24 * time.Hour},
		Clients: map[string]BuiltinOAuthClientConfig{
			" clientA ": {
				Role: "reviewer",
			},
		},
	}
	if err := validateBuiltinOAuthConfig(cfg, "/workspaces"); err == nil || !strings.Contains(err.Error(), "auth.oauth.builtin.clients") {
		t.Fatalf("expected whitespace-padded client key to be rejected, got %v", err)
	}

	if err := validateSubagentRoleConfig(" reviewer ", SubagentRoleConfig{ExecMode: "direct"}, 10*time.Minute); err == nil || !strings.Contains(err.Error(), "subagent.roles") {
		t.Fatalf("expected whitespace-padded role key to be rejected, got %v", err)
	}

	// Sanity check clean keys still pass.
	if err := validateSubagentRoleConfig("reviewer", SubagentRoleConfig{ExecMode: "direct"}, 10*time.Minute); err != nil {
		t.Fatalf("expected clean role key to pass, got %v", err)
	}
}
