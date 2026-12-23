package security

import (
	"bytes"
	"strings"
	"testing"
)

func TestFindRedactedPlaceholderSpansAndSpanInsidePlaceholder(t *testing.T) {
	raw := []byte("prefix [REDACTED][REDACTED] mid [REDACTED] end")
	spans := FindRedactedPlaceholderSpans(raw)
	want := [][2]int{{7, 17}, {17, 27}, {32, 42}}
	if len(spans) != len(want) {
		t.Fatalf("len(spans) = %d, want %d (%v)", len(spans), len(want), spans)
	}
	for i, w := range want {
		if spans[i] != w {
			t.Fatalf("spans[%d] = %v, want %v", i, spans[i], w)
		}
	}

	cases := []struct {
		name  string
		start int
		end   int
		want  bool
	}{
		{"empty_span_before", 0, 0, false},
		{"strictly_before_first", 0, 7, false},
		{"exact_first_placeholder", 7, 17, true},
		{"inside_first_placeholder", 8, 11, true},
		{"crossing_before_first", 6, 10, false},
		{"crossing_between_adjacent", 15, 19, false},
		{"exact_second_adjacent", 17, 27, true},
		{"inside_second_adjacent", 20, 26, true},
		{"between_second_and_third", 27, 32, false},
		{"exact_third_placeholder", 32, 42, true},
		{"crossing_after_third", 40, 44, false},
		{"strictly_after_third", 42, 46, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SpanInsidePlaceholder(tc.start, tc.end, spans); got != tc.want {
				t.Fatalf("SpanInsidePlaceholder(%d, %d) = %v, want %v", tc.start, tc.end, got, tc.want)
			}
		})
	}
	if SpanInsidePlaceholder(0, 3, nil) {
		t.Fatalf("nil spans should always return false")
	}
}

func TestRedactValues_PlaceholderIdempotencyAndBoundaryOverlap(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		secrets []string
		want    string
	}{
		{
			name:    "placeholder_substring_repeated_passes",
			input:   "a=RED b=[REDACTED] c=[REDACTED][REDACTED] d=REDACTED",
			secrets: []string{"RED", "REDACTED"},
			want:    "a=[REDACTED] b=[REDACTED] c=[REDACTED][REDACTED] d=[REDACTED]",
		},
		{
			name:    "secret_overlapping_placeholder_boundary_still_redacted",
			input:   "prefix [REDACTED]TAIL suffix",
			secrets: []string{"ED]TAIL"},
			want:    "prefix [REDACT[REDACTED] suffix",
		},
		{
			name:    "adjacent_placeholders_preserved",
			input:   "[REDACTED][REDACTED]",
			secrets: []string{"RED", "ACT", "ED"},
			want:    "[REDACTED][REDACTED]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			once := RedactValues([]byte(tc.input), tc.secrets)
			if string(once) != tc.want {
				t.Fatalf("first pass:\ngot:  %q\nwant: %q", string(once), tc.want)
			}
			twice := RedactValues(once, tc.secrets)
			if string(twice) != string(once) {
				t.Fatalf("second pass not idempotent:\nfirst:  %q\nsecond: %q", string(once), string(twice))
			}
			if strings.Contains(string(twice), "[[REDACTED]") {
				t.Fatalf("placeholder corrupted: %q", string(twice))
			}
		})
	}
}

func TestRedactValues_LargeRepeatedPlaceholdersPreserved(t *testing.T) {
	const repeats = 20000
	raw := bytes.Repeat([]byte("[REDACTED] "), repeats)
	out := RedactValues(raw, []string{"RED"})
	if !bytes.Equal(out, raw) {
		t.Fatalf("expected repeated [REDACTED] buffer to remain unchanged")
	}
}

func BenchmarkRedactValues_LargeRepeatedPlaceholders(b *testing.B) {
	raw := bytes.Repeat([]byte("[REDACTED] "), 20000)
	secrets := []string{"RED"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if out := RedactValues(raw, secrets); len(out) != len(raw) {
			b.Fatalf("unexpected output length %d", len(out))
		}
	}
}

func TestRedactValues_OverlappingAndSelfOverlappingSecrets(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		secrets []string
		want    string
	}{
		{
			name:    "cross_secret_overlap",
			input:   "prefix abcde suffix",
			secrets: []string{"abc", "cde"},
			want:    "prefix [REDACTED] suffix",
		},
		{
			name:    "self_overlap_run",
			input:   "aaaaa",
			secrets: []string{"aaa"},
			want:    "[REDACTED]",
		},
		{
			name:    "chained_overlap",
			input:   "abcdefg",
			secrets: []string{"abc", "cde", "efg"},
			want:    "[REDACTED]",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := string(RedactValues([]byte(tc.input), tc.secrets))
			if got != tc.want {
				t.Fatalf("RedactValues(%q, %v) = %q, want %q", tc.input, tc.secrets, got, tc.want)
			}
		})
	}
}
