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

func TestCleanTerminalOutputStripsStrayControlCharacters(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "bell backspace nul and del",
			raw:  "ok\x07a\x08b\x00c\x7fd\nkeep\tline\n",
			want: "okabcd\nkeep\tline\n",
		},
		{
			name: "csi sequence removed and bare esc dropped",
			raw:  "\x1b[31mred\x1b[0m before\x1bafter",
			want: "red beforeafter",
		},
		{
			name: "carriage return progress frames still collapsed",
			raw:  "progress 10%\rprogress 100%\x07\n",
			want: "progress 100%\n",
		},
		{
			name: "tabs and newlines preserved",
			raw:  "a\tb\nc\r\n",
			want: "a\tb\nc\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := CleanTerminalOutput(tc.raw); got != tc.want {
				t.Fatalf("CleanTerminalOutput(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
	for _, raw := range []string{"\x07", "\x08", "\x1b", "\x00", "\x7f"} {
		if got := CleanTerminalOutput(raw); got != "" {
			t.Fatalf("expected stray control character %q to be stripped, got %q", raw, got)
		}
	}
}

func TestOutputProcessorTruncationMarkerPointsAtServerLog(t *testing.T) {
	proc := NewOutputProcessor(t.TempDir(), 32, nil)
	raw := []byte(strings.Repeat("abcdefghij", 20))
	inline, truncated, logPath, err := proc.Process("marker-task", raw)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !truncated || logPath == "" {
		t.Fatalf("expected truncation with a persisted log path, got truncated=%v logPath=%q", truncated, logPath)
	}
	if !strings.Contains(inline, "full log persisted on server") {
		t.Fatalf("expected truncation marker to point at the server-side log, got %q", inline)
	}
	if !strings.Contains(inline, logPath) {
		t.Fatalf("expected truncation marker to include log path %q, got %q", logPath, inline)
	}
}
