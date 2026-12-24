package notify

import (
	"context"
	"net/smtp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestNewEmailNotifierConstructionValidation(t *testing.T) {
	_, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     "bot@example.com",
		To:       []string{"   ", "\r\n"},
	})
	if err == nil {
		t.Fatal("expected error when recipient list contains only blank/invalid entries")
	}

	_, err = NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:     true,
		SMTPHost:    "smtp.example.com",
		Username:    "bot@example.com",
		PasswordEnv: "",
		From:        "bot@example.com",
		To:          []string{"user@example.com"},
	})
	if err == nil {
		t.Fatal("expected error when username is set without password_env")
	}
}

func TestEmailNotifierSubjectPrefixAndStatusFiltering(t *testing.T) {
	t.Setenv("TEST_SMTP_PASS", "app-password")

	cfg := config.EmailNotificationConfig{
		Enabled:       true,
		SMTPHost:      "smtp.example.com",
		SMTPPort:      587,
		Username:      "bot@example.com",
		PasswordEnv:   "TEST_SMTP_PASS",
		From:          "bot@example.com",
		To:            []string{"user@example.com"},
		SubjectPrefix: "[gemini-trigger]",
		OnStatuses:    []string{"completed", "failed"},
		SendTimeout:   config.Duration{Duration: 5 * time.Second},
	}

	notifier, err := NewEmailNotifier(cfg)
	if err != nil {
		t.Fatalf("NewEmailNotifier: %v", err)
	}

	var sentCount int
	var lastMsg string
	notifier.sendFn = func(_ context.Context, addr, host string, auth smtp.Auth, from string, to []string, msg []byte, implicitTLS bool) error {
		sentCount++
		lastMsg = string(msg)
		if addr != "smtp.example.com:587" || host != "smtp.example.com" || auth == nil || from != "bot@example.com" || len(to) != 1 || implicitTLS {
			t.Errorf("unexpected smtp call args: addr=%q host=%q from=%q to=%v implicitTLS=%v", addr, host, from, to, implicitTLS)
		}
		return nil
	}

	start := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	// Killed status should be ignored by OnStatuses filter
	err = notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID:     "bg-1",
		Project:    "demo",
		WorkDir:    "/workspaces/demo",
		Command:    "sleep 60",
		Status:     "killed",
		ExitCode:   -1,
		StartedAt:  start,
		FinishedAt: start.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("unexpected error for filtered status: %v", err)
	}
	if sentCount != 0 {
		t.Fatalf("expected killed status to be skipped, got sentCount=%d", sentCount)
	}

	// Completed status should send email with configured subject prefix
	err = notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID:     "bg-2",
		Project:    "demo",
		WorkDir:    "/workspaces/demo",
		Command:    "go test ./...",
		Status:     "completed",
		ExitCode:   0,
		StartedAt:  start,
		FinishedAt: start.Add(5 * time.Second),
		LogPath:    "/var/log/workspace-mcp/tasks/bg-2.log",
		OutputTail: "PASS\nok\n",
	})
	if err != nil {
		t.Fatalf("NotifyTaskCompleted failed: %v", err)
	}
	if sentCount != 1 {
		t.Fatalf("expected 1 sent email, got %d", sentCount)
	}
	if !strings.Contains(lastMsg, "Subject: [gemini-trigger] [completed] demo (bg-2)\r\n") {
		t.Errorf("unexpected email subject in message:\n%s", lastMsg)
	}
	if !strings.Contains(lastMsg, "Log Path:  /var/log/workspace-mcp/tasks/bg-2.log") {
		t.Errorf("expected log path in email body:\n%s", lastMsg)
	}
}

func TestEmailNotifierMissingPasswordEnvFails(t *testing.T) {
	cfg := config.EmailNotificationConfig{
		Enabled:       true,
		SMTPHost:      "smtp.example.com",
		SMTPPort:      587,
		Username:      "bot@example.com",
		PasswordEnv:   "NON_EXISTENT_SMTP_PASS_VAR",
		From:          "bot@example.com",
		To:            []string{"user@example.com"},
		SubjectPrefix: "[workspace-mcp]",
		OnStatuses:    []string{"completed"},
		SendTimeout:   config.Duration{Duration: 5 * time.Second},
	}

	if _, err := NewEmailNotifier(cfg); err == nil || !strings.Contains(err.Error(), "NON_EXISTENT_SMTP_PASS_VAR") {
		t.Fatalf("expected NewEmailNotifier to fail fast on unset password env, got: %v", err)
	}

	// Verify runtime guard still rejects if the password env var is cleared after startup.
	const runtimeVar = "TEST_RUNTIME_CLEARED_SMTP_PASS"
	t.Setenv(runtimeVar, "initial-secret")
	cfg.PasswordEnv = runtimeVar
	notifier, err := NewEmailNotifier(cfg)
	if err != nil {
		t.Fatalf("NewEmailNotifier with set env: %v", err)
	}
	t.Setenv(runtimeVar, "")
	err = notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID:  "bg-3",
		Project: "demo",
		Status:  "completed",
	})
	if err == nil || !strings.Contains(err.Error(), runtimeVar) {
		t.Fatalf("expected NotifyTaskCompleted error when SMTP password env var is cleared, got: %v", err)
	}
}

func TestEmailUTF8TruncationPreservesValidUTF8(t *testing.T) {
	s := strings.Repeat("中文测试", 20)
	prefix := truncateUTF8Prefix(s, 10)
	if !utf8.ValidString(prefix) {
		t.Fatalf("truncateUTF8Prefix produced invalid UTF-8: %q", prefix)
	}
	suffix := truncateUTF8Suffix(s, 10)
	if !utf8.ValidString(suffix) {
		t.Fatalf("truncateUTF8Suffix produced invalid UTF-8: %q", suffix)
	}
}

func TestEmailNotifierDisplayNameEnvelopeAndValidation(t *testing.T) {
	if _, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     "not-an-email",
		To:       []string{"ops@example.com"},
	}); err == nil {
		t.Fatal("expected invalid From address to fail construction")
	}
	if _, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     "bot@example.com",
		To:       []string{"bad-recipient"},
	}); err == nil {
		t.Fatal("expected invalid recipient address to fail construction")
	}

	notifier, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     `"Workspace Bot" <bot@example.com>`,
		To:       []string{`"Ops Team" <ops@example.com>`},
	})
	if err != nil {
		t.Fatalf("NewEmailNotifier with display names: %v", err)
	}

	var gotFrom string
	var gotTo []string
	var gotMsg string
	notifier.sendFn = func(_ context.Context, _, _ string, _ smtp.Auth, from string, to []string, msg []byte, _ bool) error {
		gotFrom = from
		gotTo = append([]string(nil), to...)
		gotMsg = string(msg)
		return nil
	}

	now := time.Now().UTC()
	if err := notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID: "bg-dn-1", Status: "completed", StartedAt: now, FinishedAt: now.Add(-5 * time.Second),
	}); err != nil {
		t.Fatalf("NotifyTaskCompleted: %v", err)
	}
	if gotFrom != "bot@example.com" || len(gotTo) != 1 || gotTo[0] != "ops@example.com" {
		t.Fatalf("expected bare SMTP envelope addresses, got from=%q to=%v", gotFrom, gotTo)
	}
	if !strings.Contains(gotMsg, `From: "Workspace Bot" <bot@example.com>`) {
		t.Fatalf("expected display-name From header preserved, got:\n%s", gotMsg)
	}
	if !strings.Contains(gotMsg, "Duration:  0s\n") {
		t.Fatalf("expected negative duration clamped to 0s, got:\n%s", gotMsg)
	}
}
