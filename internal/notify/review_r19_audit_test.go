package notify

import (
	"testing"
	"unicode/utf8"
)

func TestTruncateWebhookUTF8_SmallMaxBytesPreservesRuneBoundary_R19(t *testing.T) {
	input := "你好世界webhook"
	for maxBytes := 1; maxBytes <= len(input)+2; maxBytes++ {
		got := truncateWebhookUTF8(input, maxBytes)
		if !utf8.ValidString(got) {
			t.Fatalf("truncateWebhookUTF8(%q, %d) produced invalid UTF-8: %q", input, maxBytes, got)
		}
		if len(got) > maxBytes {
			t.Fatalf("truncateWebhookUTF8(%q, %d) exceeded maxBytes: len=%d got=%q", input, maxBytes, len(got), got)
		}
	}
}
