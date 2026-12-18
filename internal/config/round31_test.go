package config

import (
	"testing"
	"time"
)

func TestValidateEnvVarName_RejectsControlAndEquals(t *testing.T) {
	badNames := []string{"FOO=BAR", "FOO\x00BAR", "FOO\x07BAR", "FOO\x7fBAR", "FOO BAR"}
	for _, name := range badNames {
		if err := validateEnvVarName(name, "test_env", false); err == nil {
			t.Errorf("expected validateEnvVarName(%q) to fail", name)
		}
		w := WebhookNotificationConfig{
			Enabled:        true,
			URL:            "https://hooks.example.com/notify",
			Timeout:        Duration{Duration: 5 * time.Second},
			BearerTokenEnv: name,
		}
		if err := validateWebhookNotification(w); err == nil {
			t.Errorf("expected validateWebhookNotification(BearerTokenEnv=%q) to fail", name)
		}
	}
	if err := validateEnvVarName("WORKSPACE_MCP_WEBHOOK_TOKEN", "test_env", true); err != nil {
		t.Fatalf("expected valid env name to pass, got: %v", err)
	}
}
