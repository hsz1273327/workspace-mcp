package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestEmailQuotedLocalPartAndCFWSFolding(t *testing.T) {
	n, err := NewEmailNotifier(config.EmailNotificationConfig{
		Enabled:  true,
		SMTPHost: "smtp.example.com",
		SMTPPort: 587,
		From:     `"a b"@example.com`,
		To:       []string{`"c>d"@example.com`},
	})
	if err != nil {
		t.Fatalf("NewEmailNotifier quoted local-part failed: %v", err)
	}
	if n.fromAddr != `"a b"@example.com` {
		t.Fatalf("fromAddr = %q, want quoted local-part", n.fromAddr)
	}
	if n.toAddrs[0] != `"c>d"@example.com` {
		t.Fatalf("toAddrs[0] = %q, want quoted local-part", n.toAddrs[0])
	}

	cfwsAddr := "bot@" + strings.Repeat(" ", 1100) + "example.com"
	folded := formatAndFoldAddress(cfwsAddr)
	if len(folded) > maxSMTPHeaderLineOctets {
		t.Fatalf("folded CFWS address length = %d > %d", len(folded), maxSMTPHeaderLineOctets)
	}
	if folded != "bot@example.com" {
		t.Fatalf("folded CFWS address = %q, want bot@example.com", folded)
	}
}

func TestWebhookPayloadIncludesWorkflowGuidance(t *testing.T) {
	var got WebhookPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode webhook payload: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	wn, err := NewWebhookNotifier(config.WebhookNotificationConfig{
		Enabled: true,
		URL:     srv.URL,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	ev := TaskCompletionEvent{
		TaskID:           "rev-1",
		Kind:             "review",
		Status:           "completed",
		StartedAt:        time.Now().Add(-time.Second),
		FinishedAt:       time.Now(),
		WorkflowGuidance: "Read design docs before coding.",
	}
	if err := wn.NotifyTaskCompleted(context.Background(), ev); err != nil {
		t.Fatalf("NotifyTaskCompleted: %v", err)
	}
	if got.WorkflowGuidance != ev.WorkflowGuidance {
		t.Fatalf("WorkflowGuidance = %q, want %q", got.WorkflowGuidance, ev.WorkflowGuidance)
	}
}
