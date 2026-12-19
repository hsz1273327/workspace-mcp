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

func TestRound29ExtractEmailDomain(t *testing.T) {
	cases := []struct {
		from string
		want string
	}{
		{from: "bot@example.com", want: "example.com"},
		{from: `"Workspace Bot" <bot@example.com>`, want: "example.com"},
		{from: `"bot@example.com"`, want: "workspace-mcp.local"},
		{from: "a@b@c", want: "workspace-mcp.local"},
		{from: "bot@.example.com", want: "workspace-mcp.local"},
		{from: "", want: "workspace-mcp.local"},
	}
	for _, tc := range cases {
		if got := extractEmailDomain(tc.from); got != tc.want {
			t.Errorf("extractEmailDomain(%q) = %q, want %q", tc.from, got, tc.want)
		}
	}
}
