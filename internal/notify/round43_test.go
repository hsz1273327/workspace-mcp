package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestNotifiersNormalizeMixedCaseOnStatuses(t *testing.T) {
	emailNotifier, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:    true,
		SMTPHost:   "smtp.example.com",
		From:       "bot@example.com",
		To:         []string{"user@example.com"},
		OnStatuses: []string{" FAILED ", "Completed"},
	})
	if err != nil {
		t.Fatalf("NewEmailNotifier: %v", err)
	}
	var emailSent int
	emailNotifier.sendFn = func(context.Context, string, string, smtp.Auth, string, []string, []byte, bool) error {
		emailSent++
		return nil
	}

	ev := TaskCompletionEvent{
		TaskID:     "bg-43",
		Project:    "github.com/org/repo",
		Status:     "failed",
		StartedAt:  time.Now().Add(-time.Second),
		FinishedAt: time.Now(),
	}
	if err := emailNotifier.NotifyTaskCompleted(context.Background(), ev); err != nil {
		t.Fatalf("email NotifyTaskCompleted: %v", err)
	}
	if emailSent != 1 {
		t.Fatalf("expected mixed-case OnStatuses to match lowercase event status for email, got sent=%d", emailSent)
	}

	var webhookCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webhookCalls++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	webhookNotifier, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled:    true,
		URL:        srv.URL,
		OnStatuses: []string{" FAILED ", "Completed"},
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	if err := webhookNotifier.NotifyTaskCompleted(context.Background(), ev); err != nil {
		t.Fatalf("webhook NotifyTaskCompleted: %v", err)
	}
	if webhookCalls != 1 {
		t.Fatalf("expected mixed-case OnStatuses to match lowercase event status for webhook, got calls=%d", webhookCalls)
	}
}
