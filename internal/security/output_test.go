package security

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestOutputProcessorProcessAlignsUTF8RuneBoundaries(t *testing.T) {
	content := strings.Repeat("中文🙂abc", 20)
	proc := NewOutputProcessor("", 13, nil)
	inline, truncated, _, err := proc.Process("utf8-task", []byte(content))
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncation for multibyte content")
	}
	if !utf8.ValidString(inline) {
		t.Fatalf("expected valid UTF-8 output, got invalid bytes: %q", inline)
	}

	markerStart := strings.Index(inline, "\n... [")
	if markerStart < 0 {
		t.Fatalf("expected truncation marker, got %q", inline)
	}
	markerEndRel := strings.Index(inline[markerStart:], "] ...\n")
	if markerEndRel < 0 {
		t.Fatalf("expected complete truncation marker, got %q", inline)
	}
	markerEnd := markerStart + markerEndRel + len("] ...\n")

	head := inline[:markerStart]
	tail := inline[markerEnd:]
	if head == "" || tail == "" {
		t.Fatalf("expected non-empty head and tail around marker, got head=%q tail=%q", head, tail)
	}
	if !strings.HasPrefix(content, head) {
		t.Fatalf("head split a multibyte rune or is not a prefix: %q", head)
	}
	if !strings.HasSuffix(content, tail) {
		t.Fatalf("tail split a multibyte rune or is not a suffix: %q", tail)
	}
	if !utf8.ValidString(head) || !utf8.ValidString(tail) {
		t.Fatalf("expected head and tail to be valid UTF-8, got head=%q tail=%q", head, tail)
	}
}
