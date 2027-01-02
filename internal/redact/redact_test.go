package redact

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func lowercasePercentHexForTest(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexDigit(b[i+1]) && isHexDigit(b[i+2]) {
			if b[i+1] >= 'A' && b[i+1] <= 'F' {
				b[i+1] += 'a' - 'A'
			}
			if b[i+2] >= 'A' && b[i+2] <= 'F' {
				b[i+2] += 'a' - 'A'
			}
			i += 2
		}
	}
	return string(b)
}

func TestRedactorSingleLayerVariants(t *testing.T) {
	secret := "sk-live/abc+123&=\"quoted\""
	r := New(secret)

	jsonBytes, err := json.Marshal(secret)
	if err != nil {
		t.Fatal(err)
	}
	jsonInner := string(jsonBytes[1 : len(jsonBytes)-1])

	cases := []struct {
		name  string
		input string
	}{
		{"raw", "token=" + secret + " end"},
		{"query_escaped", "q=" + url.QueryEscape(secret)},
		{"query_escaped_lower", "q=" + lowercasePercentHexForTest(url.QueryEscape(secret))},
		{"path_escaped", "p=" + url.PathEscape(secret)},
		{"path_escaped_lower", "p=" + lowercasePercentHexForTest(url.PathEscape(secret))},
		{"base64_std", "Basic " + base64.StdEncoding.EncodeToString([]byte(secret))},
		{"base64_raw_std", "hdr=" + base64.RawStdEncoding.EncodeToString([]byte(secret))},
		{"base64_url", "hdr=" + base64.URLEncoding.EncodeToString([]byte(secret))},
		{"base64_raw_url", "hdr=" + base64.RawURLEncoding.EncodeToString([]byte(secret))},
		{"json_escaped", `{"token":"` + jsonInner + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.ScrubString(tc.input)
			if !strings.Contains(got, Placeholder) {
				t.Fatalf("expected placeholder in %q", got)
			}
			if strings.Contains(got, "sk-live") {
				t.Fatalf("secret leaked in %q", got)
			}
			gotBytes := string(r.ScrubBytes([]byte(tc.input)))
			if gotBytes != got {
				t.Fatalf("ScrubBytes mismatch: %q != %q", gotBytes, got)
			}
		})
	}
}

func TestRedactorConcurrentAddAndScrub(t *testing.T) {
	r := New("initial-secret-token")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				r.AddValues(fmt.Sprintf("secret-%d-%d", id, j))
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 40; j++ {
				_ = r.ScrubString("token=initial-secret-token other=secret-1-1")
				_ = r.ScrubBytes([]byte("token=initial-secret-token"))
			}
		}()
	}
	wg.Wait()
}

func TestRedactorPlaceholderCollisionAndSinglePass(t *testing.T) {
	for _, secret := range []string{"REDACTED", "RED", "A", "D]"} {
		r := New(secret)
		got := r.ScrubString("token=" + secret + " ok")
		if strings.Contains(got, secret) {
			t.Fatalf("secret %q leaked in scrubbed output %q", secret, got)
		}
		gotBytes := string(r.ScrubBytes([]byte("token=" + secret + " ok")))
		if strings.Contains(gotBytes, secret) {
			t.Fatalf("secret %q leaked in scrubbed bytes %q", secret, gotBytes)
		}
	}
	// Multiple overlapping secrets including substrings of [REDACTED] must not cascade-rewrite.
	r := New("REDACTED", "E", "sk-super-secret")
	got := r.ScrubString("a=sk-super-secret b=REDACTED c=E")
	for _, forbidden := range []string{"sk-super-secret", "REDACTED", "E"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("forbidden secret %q leaked in %q", forbidden, got)
		}
	}
}

func TestRedactorLowercasePercentEncodingAndOverlappingSpans(t *testing.T) {
	r := New("abc", "cde", "aaa", "sk/Live+Secret")
	if got := r.ScrubString("abcde"); got != Placeholder {
		t.Fatalf("overlapping secrets left fragments: got %q, want %q", got, Placeholder)
	}
	if got := r.ScrubString("aaaaa"); got != Placeholder {
		t.Fatalf("self-overlapping secret left fragments: got %q, want %q", got, Placeholder)
	}
	in := "url=https://api.example.com?k=sk%2fLive%2bSecret"
	got := r.ScrubString(in)
	if strings.Contains(got, "sk%2fLive%2bSecret") || strings.Contains(got, "Secret") {
		t.Fatalf("lowercase percent-encoded secret leaked: %q", got)
	}

	// Mixed-case percent-hex digits (e.g. %2f with %2B, and %2F with %2b) must also be scrubbed.
	for _, mixed := range []string{
		"url=https://api.example.com?k=sk%2fLive%2BSecret",
		"url=https://api.example.com?k=sk%2FLive%2bSecret",
	} {
		if out := r.ScrubString(mixed); strings.Contains(out, "Secret") || !strings.Contains(out, Placeholder) {
			t.Fatalf("mixed-case percent-encoded secret leaked in %q -> %q", mixed, out)
		}
	}

	// Literal secret characters outside %XX must remain case-sensitive.
	wrongCase := "url=https://api.example.com?k=sk%2flive%2BSecret"
	if out := r.ScrubString(wrongCase); out != wrongCase {
		t.Fatalf("case-mismatched literal was scrubbed unexpectedly: got %q, want %q", out, wrongCase)
	}
}

func TestRedactorAdjacentNonOverlappingSecretsStayDistinct(t *testing.T) {
	r := New("secret1", "secret2")
	got := r.ScrubString("secret1secret2")
	want := Placeholder + Placeholder
	if got != want {
		t.Fatalf("adjacent secrets merged unexpectedly: got %q, want %q", got, want)
	}
}

func TestRedactorBidirectionalPlaceholderSafety(t *testing.T) {
	// Reproducer 1: variant containing the default placeholder must not be emitted.
	r1 := New("z", "a[REDACTED]b")
	got1 := r1.ScrubString("azb")
	if got1 == "a[REDACTED]b" {
		t.Fatalf("scrubbed output reproduced registered secret: %q", got1)
	}
	if strings.Contains(got1, "z") {
		t.Fatalf("secret 'z' leaked in %q", got1)
	}

	// Reproducer 2: exhausting all fixed placeholders must never fall back to empty marker.
	r2 := New("E", "*", "-", ".", "#", "\u2588", "z", "ab")
	got2 := r2.ScrubString("azb")
	if got2 == "ab" {
		t.Fatalf("empty-marker fallback synthesized registered secret 'ab'")
	}
	if got2 == "" || strings.Contains(got2, "z") {
		t.Fatalf("unexpected scrubbed output %q", got2)
	}
	var nilR *Redactor
	if got := nilR.ScrubString("hello"); got != "hello" {
		t.Fatalf("nil receiver mutated input: %q", got)
	}
}
