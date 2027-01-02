package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestWebhookNotifierPayloadAuthAndHMAC(t *testing.T) {
	t.Setenv("TEST_WH_BEARER_90", "wh-bearer-secret-90")
	t.Setenv("TEST_WH_HMAC_90", "wh-hmac-secret-90")

	var gotAuth, gotSig, gotEvent, gotTaskID string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotSig = r.Header.Get("X-Workspace-MCP-Signature-256")
		gotEvent = r.Header.Get("X-Workspace-MCP-Event")
		gotTaskID = r.Header.Get("X-Workspace-MCP-Task-ID")
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	notifier, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled:        true,
		URL:            srv.URL + "/hooks/tasks?token=should-not-log",
		BearerTokenEnv: "TEST_WH_BEARER_90",
		SecretEnv:      "TEST_WH_HMAC_90",
		OnStatuses:     []string{"completed", "failed"},
		Timeout:        config.Duration{Duration: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	if strings.Contains(notifier.RedactedTarget(), "should-not-log") {
		t.Fatalf("RedactedTarget leaked query string: %s", notifier.RedactedTarget())
	}

	now := time.Now().UTC().Truncate(time.Second)
	ev := TaskCompletionEvent{
		TaskID:     "sub-123",
		Project:    "github.com/acme/demo",
		WorkDir:    "/workspaces/github.com/acme/demo",
		Command:    "dispatch_subagent: #90 webhook (github.com/acme/demo)",
		Status:     "completed",
		ExitCode:   0,
		HeadSHA:    "5837ab61234567890abcdef1234567890abcdef1",
		StartedAt:  now.Add(-12 * time.Second),
		FinishedAt: now,
		LogPath:    "/var/log/workspace-mcp/tasks/sub-123.log",
		OutputTail: "Session ID: sess-90\n\nFinal Output:\nAll done!",
	}
	if err := notifier.NotifyTaskCompleted(context.Background(), ev); err != nil {
		t.Fatalf("NotifyTaskCompleted: %v", err)
	}

	if gotAuth != "Bearer wh-bearer-secret-90" {
		t.Fatalf("unexpected Authorization header: %q", gotAuth)
	}
	if gotEvent != "task.completed" || gotTaskID != "sub-123" {
		t.Fatalf("unexpected event/task headers: %q / %q", gotEvent, gotTaskID)
	}

	mac := hmac.New(sha256.New, []byte("wh-hmac-secret-90"))
	_, _ = mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %q, want %q", gotSig, wantSig)
	}

	var payload WebhookPayload
	if err := json.Unmarshal(gotBody, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if payload.TaskID != "sub-123" || payload.Project != "github.com/acme/demo" || payload.HeadSHA != ev.HeadSHA || payload.DurationMs != 12000 || !strings.Contains(payload.OutputTail, "Session ID: sess-90") {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}

func TestWebhookNotifierStatusFilterAndNoRedirect(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Redirect(w, r, "https://example.com/leak", http.StatusFound)
	}))
	defer srv.Close()

	notifier, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled:    true,
		URL:        srv.URL,
		OnStatuses: []string{"failed"},
		Timeout:    config.Duration{Duration: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}

	// Filtered-out status should not hit server.
	if err := notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID: "bg-1", Status: "completed", StartedAt: time.Now(), FinishedAt: time.Now(),
	}); err != nil {
		t.Fatalf("filtered status returned error: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits for filtered status, got %d", hits.Load())
	}

	// Matching status hitting a 302 redirect must NOT follow redirect and must return an error.
	err = notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID: "bg-2", Status: "failed", StartedAt: time.Now(), FinishedAt: time.Now(),
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("expected HTTP 302 error without following redirect, got %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 hit, got %d", hits.Load())
	}
}

func TestWebhookNotifierFailClosedOnMissingEnv(t *testing.T) {
	_, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled:        true,
		URL:            "https://hooks.example.com/notify",
		BearerTokenEnv: "UNSET_WEBHOOK_BEARER_TOKEN_90",
	})
	if err == nil {
		t.Fatalf("expected error when bearer_token_env is unset")
	}

	_, err = NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled:   true,
		URL:       "https://hooks.example.com/notify",
		SecretEnv: "UNSET_WEBHOOK_SECRET_90",
	})
	if err == nil {
		t.Fatalf("expected error when secret_env is unset")
	}
}

type stubNotifier struct {
	calls int
	err   error
}

func (s *stubNotifier) NotifyTaskCompleted(_ context.Context, _ TaskCompletionEvent) error {
	s.calls++
	return s.err
}

func TestMultiNotifierFanOutAndIsolation(t *testing.T) {
	if got := NewMultiNotifier(nil, nil); got != nil {
		t.Fatalf("expected nil for empty notifiers, got %T", got)
	}

	n1 := &stubNotifier{err: errors.New("smtp down")}
	n2 := &stubNotifier{}
	multi := NewMultiNotifier(nil, n1, n2)
	if multi == nil {
		t.Fatalf("expected non-nil MultiNotifier")
	}

	err := multi.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{TaskID: "t-1", Status: "completed"})
	if err == nil || !strings.Contains(err.Error(), "smtp down") {
		t.Fatalf("expected joined error from n1, got %v", err)
	}
	if n1.calls != 1 || n2.calls != 1 {
		t.Fatalf("expected both notifiers called independently, got n1=%d n2=%d", n1.calls, n2.calls)
	}
}

func TestWebhookNotifierErrorRedactsQuerySecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	closedURL := srv.URL
	srv.Close()

	const querySecret = "super-secret-query-token-xyz"
	notifier, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled: true,
		URL:     closedURL + "/hooks/tasks?token=" + querySecret,
		Timeout: config.Duration{Duration: 2 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}

	err = notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID: "bg-err-1", Status: "failed", StartedAt: time.Now(), FinishedAt: time.Now(),
	})
	if err == nil {
		t.Fatal("expected error posting to closed webhook server")
	}
	if strings.Contains(err.Error(), querySecret) {
		t.Fatalf("webhook error leaked query secret: %v", err)
	}
	if !strings.Contains(err.Error(), notifier.RedactedTarget()) {
		t.Fatalf("expected error to include redacted target %q, got %v", notifier.RedactedTarget(), err)
	}
}

func TestWebhookNotifierContextCanceledRedactsSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer srv.Close()

	const querySecret = "cancel-secret-token-abc"
	notifier, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled: true,
		URL:     srv.URL + "/hooks/tasks?key=" + querySecret,
		Timeout: config.Duration{Duration: 5 * time.Second},
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = notifier.NotifyTaskCompleted(ctx, TaskCompletionEvent{
		TaskID: "bg-cancel-1", Status: "completed", StartedAt: time.Now(), FinishedAt: time.Now(),
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if strings.Contains(err.Error(), querySecret) {
		t.Fatalf("canceled webhook error leaked query secret: %v", err)
	}
}

func TestWebhookNotifierNon2xxRedactsEchoedQuerySecret(t *testing.T) {
	cases := []struct {
		name        string
		rawSecret   string
		rawQuery    bool
		extraQP     string
		forbid      []string
		wantContain string
		bodyFn      func(r *http.Request, rawSecret string) string
	}{
		{
			name:      "request_uri_echo",
			rawSecret: "echoed-secret-token-456",
			bodyFn:    func(r *http.Request, _ string) string { return "upstream failed for " + r.URL.RequestURI() },
		},
		{
			name:      "standalone_value_echo",
			rawSecret: "standalone-secret-789",
			bodyFn:    func(_ *http.Request, raw string) string { return "bad token: " + raw },
		},
		{
			name:      "percent_encoded_value_echo",
			rawSecret: "a+b/c=d",
			bodyFn:    func(_ *http.Request, raw string) string { return "rejected " + url.QueryEscape(raw) },
		},
		{
			name:      "short_kv_echo",
			rawSecret: "abc12",
			extraQP:   "&mode=1",
			bodyFn:    func(_ *http.Request, raw string) string { return "invalid param token=" + raw },
		},
		{
			name:      "alternate_encoding_echo",
			rawSecret: "a b/c",
			extraQP:   "&mode=1",
			forbid:    []string{"a%20b%2fc"},
			bodyFn:    func(_ *http.Request, _ string) string { return "invalid param token=a%20b%2fc" },
		},
		{
			name:      "straddles_256_byte_boundary",
			rawSecret: "boundary-secret-token-xyz",
			forbid:    []string{"boundary"},
			bodyFn:    func(_ *http.Request, raw string) string { return strings.Repeat("x", 240) + raw },
		},
		{
			name:      "escaped_expansion_boundary",
			rawSecret: strings.Repeat("/", 40),
			rawQuery:  true,
			forbid:    []string{"%2F%2F%2F"},
			bodyFn: func(_ *http.Request, raw string) string {
				return strings.Repeat("x", 248) + url.QueryEscape(raw)
			},
		},
		{
			name:        "leading_whitespace_limit_cut",
			rawSecret:   "partial-limit-secret-token-0123",
			forbid:      []string{"partial-limit"},
			wantContain: strings.Repeat("x", 156),
			bodyFn: func(r *http.Request, raw string) string {
				target := "http://" + r.Host + "/hooks/tasks?token=" + url.QueryEscape(raw)
				readLimit := maxWebhookErrBodyBytes + maxWebhookRedactionPatternLen(target)
				pad := readLimit - 100 - (len(raw) - 1)
				return strings.Repeat(" ", 100) + strings.Repeat("x", pad) + raw
			},
		},
		{
			name:        "expanding_redaction_in_tail_window",
			rawSecret:   "LEAKME" + strings.Repeat("x=y", 10),
			extraQP:     "&x=y",
			forbid:      []string{"LEAKME"},
			wantContain: strings.Repeat("a", 156),
			bodyFn: func(r *http.Request, raw string) string {
				target := "http://" + r.Host + "/hooks/tasks?token=" + url.QueryEscape(raw) + "&x=y"
				readLimit := maxWebhookErrBodyBytes + maxWebhookRedactionPatternLen(target)
				pad := readLimit - 100 - (len(raw) - 1)
				return strings.Repeat(" ", 100) + strings.Repeat("a", pad) + raw
			},
		},
		{
			name:        "utf8_multibyte_cut_boundary",
			rawSecret:   "utf8-boundary-secret-token-99",
			forbid:      []string{"utf8-boundary"},
			wantContain: strings.Repeat("中", 85),
			bodyFn: func(_ *http.Request, raw string) string {
				// 85 * 3 = 255 bytes + 1st byte of 86th '中' straddles the 256-byte raw cutoff;
				// append filler + secret beyond 256 bytes so LimitReader hits readLimit.
				return strings.Repeat("中", 86) + strings.Repeat("z", 200) + raw
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusBadGateway)
				_, _ = w.Write([]byte(tc.bodyFn(r, tc.rawSecret)))
			}))
			defer srv.Close()

			qp := url.QueryEscape(tc.rawSecret)
			if tc.rawQuery {
				qp = tc.rawSecret
			}
			notifier, err := NewWebhookNotifier(config.WebhookNotificationConfig{
				Enabled: true,
				URL:     srv.URL + "/hooks/tasks?token=" + qp + tc.extraQP,
				Timeout: config.Duration{Duration: 5 * time.Second},
			})
			if err != nil {
				t.Fatalf("NewWebhookNotifier: %v", err)
			}

			err = notifier.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
				TaskID: "bg-echo-1", Status: "failed", StartedAt: time.Now(), FinishedAt: time.Now(),
			})
			if err == nil || !strings.Contains(err.Error(), "HTTP 502") {
				t.Fatalf("expected HTTP 502 error, got %v", err)
			}
			if !utf8.ValidString(err.Error()) {
				t.Fatalf("webhook non-2xx error is not valid UTF-8: %q", err.Error())
			}
			if strings.Contains(err.Error(), tc.rawSecret) || strings.Contains(err.Error(), url.QueryEscape(tc.rawSecret)) {
				t.Fatalf("webhook non-2xx error leaked secret: %v", err)
			}
			for _, forbidden := range tc.forbid {
				if strings.Contains(err.Error(), forbidden) {
					t.Fatalf("webhook non-2xx error leaked %q: %v", forbidden, err)
				}
			}
			if tc.wantContain != "" && !strings.Contains(err.Error(), tc.wantContain) {
				t.Fatalf("webhook non-2xx error missing expected benign prefix %q: %v", tc.wantContain, err)
			}
		})
	}
}

func TestRedactWebhookURLErrorNestedAndNil(t *testing.T) {
	const secret = "secret-in-url"
	const target = "https://hooks.example.com/notify"

	nested := &url.Error{
		Op:  "Post",
		URL: target + "?token=" + secret,
		Err: &url.Error{
			Op:  "Dial",
			URL: target + "?token=" + secret,
			Err: context.Canceled,
		},
	}
	got := redactWebhookURLError("webhook POST failed", target, nested)
	if !errors.Is(got, context.Canceled) {
		t.Fatalf("expected errors.Is(context.Canceled), got %v", got)
	}
	if strings.Contains(got.Error(), secret) || !strings.Contains(got.Error(), target) {
		t.Fatalf("unexpected redacted nested error: %v", got)
	}

	nilLeaf := &url.Error{Op: "Post", URL: target + "?token=" + secret, Err: nil}
	gotNil := redactWebhookURLError("webhook POST failed", target, nilLeaf)
	if strings.Contains(gotNil.Error(), secret) || !strings.Contains(gotNil.Error(), "request error") {
		t.Fatalf("unexpected redacted nil-leaf error: %v", gotNil)
	}
}

func TestWebhookRedactionHelpers(t *testing.T) {
	if got := lowerPercentHex("a%2Fb%3Ac%20d%ZZ"); got != "a%2fb%3ac%20d%ZZ" {
		t.Fatalf("lowerPercentHex mismatch: got %q", got)
	}
	if got := lowerPercentHex("plain"); got != "plain" {
		t.Fatalf("lowerPercentHex altered plain string: got %q", got)
	}
	// Raw '/' expands to '%2F' (3x), so k=variant exceeds len(targetURL).
	raw := strings.Repeat("/", 40)
	target := "https://hooks.example.com/h?token=" + raw
	wantMin := len("token=") + len(url.QueryEscape(raw))
	if got := maxWebhookRedactionPatternLen(target); got < wantMin {
		t.Fatalf("maxWebhookRedactionPatternLen(%q) = %d, want >= %d", target, got, wantMin)
	}
	if got := maxWebhookRedactionPatternLen("://bad-url"); got != len("://bad-url") {
		t.Fatalf("maxWebhookRedactionPatternLen invalid URL mismatch: got %d", got)
	}
	if got := truncateWebhookUTF8("hello", 0); got != "" {
		t.Fatalf("truncateWebhookUTF8(0) = %q, want empty", got)
	}
	if got := truncateWebhookUTF8("hello", -5); got != "" {
		t.Fatalf("truncateWebhookUTF8(-5) = %q, want empty", got)
	}
}

func TestNewWebhookNotifierValidationDenied(t *testing.T) {
	cases := []struct {
		name string
		cfg  config.WebhookNotificationConfig
	}{
		{"disabled", config.WebhookNotificationConfig{Enabled: false, URL: "https://hooks.example.com/ok"}},
		{"empty_url", config.WebhookNotificationConfig{Enabled: true, URL: ""}},
		{"non_http_scheme", config.WebhookNotificationConfig{Enabled: true, URL: "ftp://hooks.example.com/ok"}},
		{"embedded_credentials", config.WebhookNotificationConfig{Enabled: true, URL: "https://user:pass@hooks.example.com/ok"}},
		{"missing_bearer_env", config.WebhookNotificationConfig{Enabled: true, URL: "https://hooks.example.com/ok", BearerTokenEnv: "UNSET_WH_BEARER_TEST_XYZ"}},
		{"missing_secret_env", config.WebhookNotificationConfig{Enabled: true, URL: "https://hooks.example.com/ok", SecretEnv: "UNSET_WH_SECRET_TEST_XYZ"}},
		{"blank_on_status", config.WebhookNotificationConfig{Enabled: true, URL: "https://hooks.example.com/ok", OnStatuses: []string{"completed", "   "}}},
	}
	for _, tc := range cases {
		if _, err := NewWebhookNotifier(tc.cfg); err == nil {
			t.Fatalf("expected NewWebhookNotifier(%s) to fail", tc.name)
		}
	}
	if _, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:    true,
		SMTPHost:   "smtp.example.com",
		From:       "bot@example.com",
		To:         []string{"dev@example.com"},
		OnStatuses: []string{"failed", ""},
	}); err == nil {
		t.Fatalf("expected NewEmailNotifier with blank on_statuses entry to fail")
	}
}
