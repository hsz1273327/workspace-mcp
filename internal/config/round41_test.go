package config

import (
	"testing"
	"time"
)

func TestValidateNotificationOnStatusesTrimsWhitespace(t *testing.T) {
	emailCfg := EmailNotificationConfig{
		Enabled:     true,
		SMTPHost:    "smtp.example.com",
		SMTPPort:    587,
		From:        "bot@example.com",
		To:          []string{"dev@example.com"},
		SendTimeout: Duration{Duration: 10 * time.Second},
		OnStatuses:  []string{" completed ", " FAILED "},
	}
	if err := validateEmailNotification(emailCfg); err != nil {
		t.Fatalf("expected trimmed email on_statuses to pass validation, got: %v", err)
	}

	webhookCfg := WebhookNotificationConfig{
		Enabled:    true,
		URL:        "https://hooks.example.com/notify",
		Timeout:    Duration{Duration: 10 * time.Second},
		OnStatuses: []string{" killed ", " TIMED_OUT "},
	}
	if err := validateWebhookNotification(webhookCfg); err != nil {
		t.Fatalf("expected trimmed webhook on_statuses to pass validation, got: %v", err)
	}
	webhookCfg.OnStatuses = []string{" unknown "}
	if err := validateWebhookNotification(webhookCfg); err == nil {
		t.Fatal("expected invalid trimmed status to fail validation")
	}
}
