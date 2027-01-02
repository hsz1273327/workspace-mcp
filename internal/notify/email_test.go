package notify

import (
	"context"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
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
	if !strings.Contains(gotMsg, "Content-Transfer-Encoding: quoted-printable\r\n") {
		t.Fatalf("expected quoted-printable header, got:\n%s", gotMsg)
	}
	parsed, err := mail.ReadMessage(strings.NewReader(gotMsg))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	decodedBody, err := io.ReadAll(quotedprintable.NewReader(parsed.Body))
	if err != nil {
		t.Fatalf("quotedprintable decode: %v", err)
	}
	if !strings.Contains(strings.ReplaceAll(string(decodedBody), "\r\n", "\n"), "Duration:  0s\n") {
		t.Fatalf("expected negative duration clamped to 0s in decoded body, got:\n%s", string(decodedBody))
	}
}

func TestBuildRFC822MessageQuotedPrintableAndLineLimits(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{
			name: "long_ascii_line",
			body: "header line\n" + strings.Repeat("a", 2500) + "\nfooter\n",
		},
		{
			name: "long_utf8_chinese_line",
			body: "任务完成摘要:\n" + strings.Repeat("代码审查发现关键问题并已修复=", 120) + "\n结束\n",
		},
		{
			name: "long_minified_json_and_special_chars",
			body: `{"type":"message_update","delta":"` + strings.Repeat(`escaped=\"val\" & 100%=ok `, 110) + `"}` + "\n.leading-dot-line\ntrailing-spaces   \n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildRFC822Message("bot@example.com", []string{"dev@example.com"}, "[workspace-mcp] [completed] demo (rev-1)", tc.body)
			rawStr := string(raw)

			// Verify every physical CRLF-delimited line in the entire RFC 822 message is <= 998 octets.
			for idx, line := range strings.Split(rawStr, "\r\n") {
				if len(line) > 998 {
					t.Fatalf("physical line %d exceeds RFC 5321 998-octet limit: len=%d", idx, len(line))
				}
			}

			parts := strings.SplitN(rawStr, "\r\n\r\n", 2)
			if len(parts) != 2 {
				t.Fatalf("expected RFC 822 header/body separator, got:\n%s", rawStr)
			}
			if !strings.Contains(parts[0], "Content-Transfer-Encoding: quoted-printable") {
				t.Fatalf("missing Content-Transfer-Encoding: quoted-printable header:\n%s", parts[0])
			}
			// Verify every physical body line satisfies RFC 2045 §6.7 <= 76 octets.
			for idx, line := range strings.Split(parts[1], "\r\n") {
				if len(line) > 76 {
					t.Fatalf("encoded body line %d exceeds 76-octet quoted-printable limit: len=%d line=%q", idx, len(line), line)
				}
			}

			msg, err := mail.ReadMessage(strings.NewReader(rawStr))
			if err != nil {
				t.Fatalf("mail.ReadMessage failed: %v", err)
			}
			decoded, err := io.ReadAll(quotedprintable.NewReader(msg.Body))
			if err != nil {
				t.Fatalf("quotedprintable.NewReader failed: %v", err)
			}
			gotNorm := strings.ReplaceAll(string(decoded), "\r\n", "\n")
			wantNorm := strings.ReplaceAll(tc.body, "\r\n", "\n")
			if gotNorm != wantNorm {
				t.Fatalf("round-trip decoded body mismatch:\ngot len=%d want len=%d", len(gotNorm), len(wantNorm))
			}
		})
	}
}

func TestBuildRFC822MessageSubjectAndToFolding(t *testing.T) {
	dec := new(mime.WordDecoder)
	subjects := []struct {
		name    string
		subject string
	}{
		{
			name:    "non_ascii_chinese_subject",
			subject: "[workspace-mcp] [completed] 代码审查任务已完成，包含超长中文标题测试 " + strings.Repeat("审查通过", 40) + " (rev-99)",
		},
		{
			name:    "long_ascii_subject_with_spaces",
			subject: "[workspace-mcp] [completed] " + strings.Repeat("segment ", 160) + "(bg-99)",
		},
		{
			name:    "long_uninterrupted_ascii_token_subject",
			subject: "[workspace-mcp] " + strings.Repeat("x", 1200),
		},
		{
			name:    "exact_multiple_of_45_bytes_945",
			subject: strings.Repeat("x", 945),
		},
		{
			name:    "exact_multiple_of_45_bytes_990",
			subject: strings.Repeat("x", 990),
		},
	}

	recipients := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		recipients = append(recipients, "recipient-"+strings.Repeat("a", 15)+"@example.com")
	}

	for _, tc := range subjects {
		t.Run(tc.name, func(t *testing.T) {
			raw := string(buildRFC822Message("bot@example.com", recipients, tc.subject, "ok\n"))
			for idx, line := range strings.Split(raw, "\r\n") {
				if len(line) > 998 {
					t.Fatalf("physical line %d exceeds 998 octets: len=%d", idx, len(line))
				}
			}
			msg, err := mail.ReadMessage(strings.NewReader(raw))
			if err != nil {
				t.Fatalf("mail.ReadMessage: %v", err)
			}
			decodedSubj, err := dec.DecodeHeader(msg.Header.Get("Subject"))
			if err != nil {
				t.Fatalf("DecodeHeader(Subject): %v", err)
			}
			if decodedSubj != tc.subject {
				t.Fatalf("Subject round-trip mismatch:\ngot:  %q\nwant: %q", decodedSubj, tc.subject)
			}
			parsedTo, err := mail.ParseAddressList(msg.Header.Get("To"))
			if err != nil {
				t.Fatalf("ParseAddressList(To): %v", err)
			}
			if len(parsedTo) != len(recipients) {
				t.Fatalf("expected %d recipients, got %d", len(recipients), len(parsedTo))
			}
		})
	}

	// Regression: exact 45-byte chunk boundary must not panic.
	exact45 := strings.Repeat("a", maxEncodedWordRawChunkBytes)
	decoded45, err := dec.DecodeHeader(encodeOversizedTokenRFC2047(exact45))
	if err != nil {
		t.Fatalf("DecodeHeader(exact45): %v", err)
	}
	if decoded45 != exact45 {
		t.Fatalf("exact45 mismatch: got %q want %q", decoded45, exact45)
	}
}

func TestBuildRFC822MessageLongDisplayNamesAndAddressLimits(t *testing.T) {
	longFromName := "Workspace Bot " + strings.Repeat("LongDisplayName", 80)
	longToName := "运维团队通知组 " + strings.Repeat("超长中文收件人显示名", 60)
	fromHeader := `"` + longFromName + `" <bot@example.com>`
	toHeader := `"` + longToName + `" <ops@example.com>`

	raw := string(buildRFC822Message(fromHeader, []string{toHeader}, "[workspace-mcp] [completed] demo (rev-2)", "ok\n"))
	for idx, line := range strings.Split(raw, "\r\n") {
		if len(line) > 998 {
			t.Fatalf("physical line %d exceeds 998 octets: len=%d", idx, len(line))
		}
	}

	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("mail.ReadMessage: %v", err)
	}
	parsedFrom, err := mail.ParseAddress(msg.Header.Get("From"))
	if err != nil {
		t.Fatalf("mail.ParseAddress(From): %v", err)
	}
	if parsedFrom.Address != "bot@example.com" || parsedFrom.Name != longFromName {
		t.Fatalf("From round-trip mismatch: got Name=%q Addr=%q", parsedFrom.Name, parsedFrom.Address)
	}
	parsedTo, err := mail.ParseAddressList(msg.Header.Get("To"))
	if err != nil {
		t.Fatalf("mail.ParseAddressList(To): %v", err)
	}
	if len(parsedTo) != 1 || parsedTo[0].Address != "ops@example.com" || parsedTo[0].Name != longToName {
		t.Fatalf("To round-trip mismatch: got %+v", parsedTo)
	}

	// Bare email addresses exceeding RFC 5321's 254-octet limit must be rejected at construction.
	oversizedAddr := strings.Repeat("a", 243) + "@example.com"
	if _, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     oversizedAddr,
		To:       []string{"ops@example.com"},
	}); err == nil {
		t.Fatal("expected oversized From address to fail construction")
	}
	if _, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     "bot@example.com",
		To:       []string{oversizedAddr},
	}); err == nil {
		t.Fatal("expected oversized To address to fail construction")
	}
	// Boundary 254-octet address must be accepted.
	exact254 := strings.Repeat("a", 242) + "@example.com"
	if _, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		From:     exact254,
		To:       []string{"ops@example.com"},
	}); err != nil {
		t.Fatalf("expected 254-octet From address to pass construction: %v", err)
	}
}

func TestEmailNotifierWorkflowGuidanceSeparation(t *testing.T) {
	start := time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)

	withGuidance := formatBody(TaskCompletionEvent{
		TaskID:           "rev-arch-1",
		Project:          "github.com/acme/demo",
		WorkDir:          "/workspaces/demo",
		Command:          "review_code[arch]",
		Status:           "completed",
		ExitCode:         0,
		StartedAt:        start,
		FinishedAt:       start.Add(3 * time.Second),
		WorkflowGuidance: "Design-doc arch review: stay at architecture level.",
		OutputTail:       "**Verdict**: APPROVE\n",
	})
	if !strings.Contains(withGuidance, "--- Workflow Guidance ---\nDesign-doc arch review: stay at architecture level.\n") {
		t.Fatalf("expected dedicated Workflow Guidance block in email body:\n%s", withGuidance)
	}
	if !strings.Contains(withGuidance, "--- Output Tail ---\n**Verdict**: APPROVE\n") {
		t.Fatalf("expected Output Tail preserved separately from Workflow Guidance:\n%s", withGuidance)
	}

	withoutGuidance := formatBody(TaskCompletionEvent{
		TaskID:     "rev-diff-1",
		Project:    "github.com/acme/demo",
		WorkDir:    "/workspaces/demo",
		Command:    "review_code[diff]",
		Status:     "completed",
		ExitCode:   0,
		StartedAt:  start,
		FinishedAt: start.Add(2 * time.Second),
		OutputTail: "**Verdict**: APPROVE\n",
	})
	if strings.Contains(withoutGuidance, "--- Workflow Guidance ---") {
		t.Fatalf("expected Workflow Guidance block to be omitted when empty:\n%s", withoutGuidance)
	}
}

func TestEmailNotifierHeadSHAInSubjectAndBody(t *testing.T) {
	n := &EmailNotifier{cfg: config.EmailNotificationConfig{SubjectPrefix: "[workspace-mcp]"}}
	start := time.Date(2026, 12, 31, 1, 0, 0, 0, time.UTC)
	const fullSHA = "5837ab61234567890abcdef1234567890abcdef1"

	ev := TaskCompletionEvent{
		TaskID:     "rev-4344",
		Project:    "github.com/hsz1273327/workspace-mcp",
		WorkDir:    "/workspaces/repo",
		Command:    "review_code[diff]",
		Status:     "completed",
		ExitCode:   0,
		HeadSHA:    fullSHA,
		StartedAt:  start,
		FinishedAt: start.Add(2 * time.Second),
	}

	gotSubj := n.formatSubject(ev)
	wantSubj := "[workspace-mcp] [completed] github.com/hsz1273327/workspace-mcp (rev-4344 @ 5837ab6)"
	if gotSubj != wantSubj {
		t.Fatalf("formatSubject = %q, want %q", gotSubj, wantSubj)
	}
	gotBody := formatBody(ev)
	wantLine := "Head SHA:  " + fullSHA + "\n"
	if !strings.Contains(gotBody, wantLine) {
		t.Fatalf("expected %q in body:\n%s", wantLine, gotBody)
	}

	evNoSHA := ev
	evNoSHA.HeadSHA = ""
	if got := n.formatSubject(evNoSHA); got != "[workspace-mcp] [completed] github.com/hsz1273327/workspace-mcp (rev-4344)" {
		t.Fatalf("formatSubject without HeadSHA = %q", got)
	}
	if strings.Contains(formatBody(evNoSHA), "Head SHA:") {
		t.Fatalf("expected Head SHA omitted when empty")
	}

	hostile := []struct {
		name   string
		taskID string
		sha    string
		want   string
	}{
		{name: "non-hex ref", taskID: "rev-1", sha: "refs/heads/feature/x", want: "[workspace-mcp] [completed] github.com/hsz1273327/workspace-mcp (rev-1)"},
		{name: "crlf injection", taskID: "rev-1", sha: "5837ab6\r\nBcc: evil@example.com", want: "[workspace-mcp] [completed] github.com/hsz1273327/workspace-mcp (rev-1)"},
		{name: "empty task id", taskID: "", sha: fullSHA, want: "[workspace-mcp] [completed] github.com/hsz1273327/workspace-mcp ()"},
		{name: "short hex kept", taskID: "rev-2", sha: "abc123", want: "[workspace-mcp] [completed] github.com/hsz1273327/workspace-mcp (rev-2 @ abc123)"},
	}
	for _, tc := range hostile {
		t.Run(tc.name, func(t *testing.T) {
			caseEv := ev
			caseEv.TaskID = tc.taskID
			caseEv.HeadSHA = tc.sha
			if got := n.formatSubject(caseEv); got != tc.want {
				t.Fatalf("formatSubject(%q, %q) = %q, want %q", tc.taskID, tc.sha, got, tc.want)
			}
		})
	}
}
