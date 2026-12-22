package security

import "testing"

func TestRedactValuesSinglePassNoPlaceholderRescan(t *testing.T) {
	// Secrets include substrings of "[REDACTED]" and overlapping prefixes.
	secrets := []string{"supersecret", "abcdef", "abc", "RED", "ACT", "ED", "["}

	raw := []byte("tok=supersecret mid=abcdef short=abc raw=RED ok")
	got := string(RedactValues(raw, secrets))
	want := "tok=[REDACTED] mid=[REDACTED] short=[REDACTED] raw=[REDACTED] ok"
	if got != want {
		t.Fatalf("RedactValues mismatch:\n got: %q\nwant: %q", got, want)
	}

	// No-match fast path returns the original content untouched.
	clean := []byte("nothing sensitive here")
	if gotClean := string(RedactValues(clean, secrets)); gotClean != string(clean) {
		t.Fatalf("unexpected mutation on clean input: %q", gotClean)
	}

	// OutputProcessor.RedactSecrets delegates to single-pass RedactValues.
	op := NewOutputProcessor("", 4096, nil)
	op.AddRedactValues("supersecret", "RED", "ED", "[")
	gotOP := string(op.RedactSecrets([]byte("a=supersecret b=RED c=[")))
	wantOP := "a=[REDACTED] b=[REDACTED] c=[REDACTED]"
	if gotOP != wantOP {
		t.Fatalf("OutputProcessor.RedactSecrets mismatch:\n got: %q\nwant: %q", gotOP, wantOP)
	}
}
