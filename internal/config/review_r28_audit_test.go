package config

import (
	"strings"
	"testing"
	"time"
)

func TestValidateEmailNotificationRejectsInvalidSMTPHostAndUsername(t *testing.T) {
	base := EmailNotificationConfig{
		Enabled:     true,
		SMTPHost:    "smtp.example.com",
		SMTPPort:    587,
		From:        "bot@example.com",
		To:          []string{"user@example.com"},
		SendTimeout: Duration{Duration: 10 * time.Second},
	}
	if err := validateEmailNotification(base); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	ipv6Cfg := base
	ipv6Cfg.SMTPHost = "::1"
	if err := validateEmailNotification(ipv6Cfg); err != nil {
		t.Fatalf("expected bare IPv6 smtp_host to be allowed, got %v", err)
	}

	portCfg := base
	portCfg.SMTPHost = "smtp.example.com:587"
	if err := validateEmailNotification(portCfg); err == nil || !strings.Contains(err.Error(), "embedded port") {
		t.Fatalf("expected embedded port error, got %v", err)
	}

	ctrlHost := base
	ctrlHost.SMTPHost = "smtp.example.com\r\n"
	if err := validateEmailNotification(ctrlHost); err == nil {
		t.Fatalf("expected CRLF smtp_host to be rejected")
	}

	ctrlUser := base
	ctrlUser.Username = "user\r\n"
	ctrlUser.PasswordEnv = "SMTP_PASS"
	if err := validateEmailNotification(ctrlUser); err == nil || !strings.Contains(err.Error(), "username") {
		t.Fatalf("expected CRLF username error, got %v", err)
	}
}
