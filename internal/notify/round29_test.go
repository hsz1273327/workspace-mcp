package notify

import (
	"strings"
	"testing"
)

func TestRound29BuildRFC822MessageIncludesDateAndMessageID(t *testing.T) {
	raw := string(buildRFC822Message("bot@example.com", []string{"dev@example.com"}, "Build done", "all green"))
	if !strings.Contains(raw, "\r\nDate: ") {
		t.Fatalf("expected RFC 5322 Date header, got:\n%s", raw)
	}
	if !strings.Contains(raw, "\r\nMessage-ID: <") || !strings.Contains(raw, "@example.com>\r\n") {
		t.Fatalf("expected RFC 5322 Message-ID header with sender domain, got:\n%s", raw)
	}
	raw2 := string(buildRFC822Message("bot@example.com", []string{"dev@example.com"}, "Build done", "all green"))
	if raw == raw2 {
		t.Fatalf("expected unique Message-ID across messages")
	}
}
