package subagent

import (
	"strings"
	"testing"
)

func TestReviewBoundedBufferCapsMemory(t *testing.T) {
	b := &reviewBoundedBuffer{limit: 512}
	chunk := []byte(strings.Repeat("Z", 2048))
	for i := 0; i < 5; i++ {
		n, err := b.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("Write returned (%d, %v), want (%d, nil)", n, err, len(chunk))
		}
	}
	if !b.truncated || b.buf.Len() != 512 {
		t.Fatalf("expected truncated=true and len=512, got truncated=%v len=%d", b.truncated, b.buf.Len())
	}
}
