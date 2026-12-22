package notify

import (
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestNewEmailNotifierRejectsInvalidSMTPHostAndUsername(t *testing.T) {
	base := config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		SMTPPort: 587,
		From:     "bot@example.com",
		To:       []string{"user@example.com"},
	}
	if _, err := NewEmailNotifier(base); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	ipv6Cfg := base
	ipv6Cfg.SMTPHost = "::1"
	if _, err := NewEmailNotifier(ipv6Cfg); err != nil {
		t.Fatalf("expected bare IPv6 smtp_host to be allowed, got %v", err)
	}

	portCfg := base
	portCfg.SMTPHost = "smtp.example.com:587"
	if _, err := NewEmailNotifier(portCfg); err == nil || !strings.Contains(err.Error(), "embedded port") {
		t.Fatalf("expected embedded port error, got %v", err)
	}

	spaceHost := base
	spaceHost.SMTPHost = "smtp.example.com bad"
	if _, err := NewEmailNotifier(spaceHost); err == nil || !strings.Contains(err.Error(), "control or whitespace") {
		t.Fatalf("expected whitespace host error, got %v", err)
	}

	ctrlUser := base
	ctrlUser.Username = "user\x00name"
	ctrlUser.PasswordEnv = "SMTP_PASS"
	if _, err := NewEmailNotifier(ctrlUser); err == nil || !strings.Contains(err.Error(), "control characters") {
		t.Fatalf("expected control char username error, got %v", err)
	}
}
