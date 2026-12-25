package redact

import (
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestRedactorVariants(t *testing.T) {
	secret := "sk-live/abc+123&=\"quoted\""
	r := New(secret)

	cases := []struct {
		name  string
		input string
	}{
		{"raw", "token=" + secret + " end"},
		{"query_escaped", "q=" + url.QueryEscape(secret)},
		{"path_escaped", "p=" + url.PathEscape(secret)},
		{"base64_std", "Basic " + base64.StdEncoding.EncodeToString([]byte(secret))},
		{"base64_raw_url", "hdr=" + base64.RawURLEncoding.EncodeToString([]byte(secret))},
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

func TestRedactorLowercasePercentEncoding(t *testing.T) {
	r := New("sk/Live+Secret")
	// Lowercase %2f / %2b with preserved literal case 'Live' / 'Secret'.
	in := "url=https://api.example.com?k=sk%2fLive%2bSecret"
	got := r.ScrubString(in)
	if strings.Contains(got, "sk%2fLive%2bSecret") || strings.Contains(got, "Secret") {
		t.Fatalf("lowercase percent-encoded secret leaked: %q", got)
	}
}

func TestRedactorRFC3986AndEncodeURIComponent(t *testing.T) {
	secret := "Bearer tok+/x=y&z:@!"
	r := New(secret)
	cases := []struct {
		name  string
		input string
	}{
		{"rfc3986_upper", "echo=Bearer%20tok%2B%2Fx%3Dy%26z%3A%40%21"},
		{"rfc3986_lower", "echo=Bearer%20tok%2b%2fx%3dy%26z%3a%40%21"},
		{"encodeURIComponent_upper", "echo=Bearer%20tok%2B%2Fx%3Dy%26z%3A%40!"},
		{"encodeURIComponent_lower", "echo=Bearer%20tok%2b%2fx%3dy%26z%3a%40!"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.ScrubString(tc.input)
			if strings.Contains(got, "Bearer") || strings.Contains(got, "tok") {
				t.Fatalf("encoded secret leaked in %q", got)
			}
			if !strings.Contains(got, Placeholder) {
				t.Fatalf("expected placeholder in %q", got)
			}
		})
	}
}

func TestRedactorJSONUnicodeAndSlashEscapes(t *testing.T) {
	r := New("sk/live-key", "秘密token")
	cases := []struct {
		name      string
		input     string
		forbidden string
	}{
		{"ascii_unicode_lower", `{"k":"\u0073\u006b/live-key"}`, "live-key"},
		{"ascii_unicode_upper", `{"k":"\u0073\u006B\u002Flive-key"}`, "live-key"},
		{"escaped_slash", `{"k":"sk\/live-key"}`, "live-key"},
		{"non_ascii_ensure_ascii", `{"k":"\u79d8\u5bc6token"}`, "token"},
		{"non_ascii_upper_hex", `{"k":"\u79D8\u5BC6token"}`, "token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.ScrubString(tc.input)
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("JSON-escaped secret leaked in %q", got)
			}
			if !strings.Contains(got, Placeholder) {
				t.Fatalf("expected placeholder in %q", got)
			}
			if gotB := string(r.ScrubBytes([]byte(tc.input))); gotB != got {
				t.Fatalf("ScrubBytes mismatch: %q != %q", gotB, got)
			}
		})
	}
}

func TestRedactorMultiLayerJSONEscapes(t *testing.T) {
	r := New("sk/live-key", "秘密token")
	cases := []struct {
		name      string
		input     string
		forbidden string
	}{
		{"double_escaped_unicode", `{"msg":"\\u0073\\u006b/live-key"}`, "live-key"},
		{"double_escaped_slash", `{"msg":"sk\\/live-key"}`, "live-key"},
		{"triple_escaped_unicode", `{"msg":"\\\\u0073\\\\u006b\\\\/live-key"}`, "live-key"},
		{"quad_escaped_non_ascii", `{"msg":"\\\\\\\\u79d8\\\\\\\\u5bc6token"}`, "token"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := r.ScrubString(tc.input)
			if strings.Contains(got, tc.forbidden) {
				t.Fatalf("multi-layer JSON-escaped secret leaked in %q", got)
			}
			if !strings.Contains(got, Placeholder) {
				t.Fatalf("expected placeholder in %q", got)
			}
		})
	}
}

func TestRedactorMixedEscapedAndLiteralMultibyteEnding(t *testing.T) {
	r := New("秘密")
	in := `{"k":"\u79d8密"}`
	got := r.ScrubString(in)
	if strings.Contains(got, "密") || strings.Contains(got, `秘`) {
		t.Fatalf("mixed escaped+literal multibyte secret leaked: %q", got)
	}
	if got != `{"k":"`+Placeholder+`"}` {
		t.Fatalf("unexpected scrubbed output: %q", got)
	}
	if gotB := string(r.ScrubBytes([]byte(in))); gotB != got {
		t.Fatalf("ScrubBytes mismatch: %q != %q", gotB, got)
	}
}

func TestRedactorOverlappingAndPercentVariants(t *testing.T) {
	r := New("abc", "cde", "aaa", "sk/live+secret")
	if got := r.ScrubString("abcde"); got != Placeholder {
		t.Fatalf("overlapping secrets left fragments: got %q, want %q", got, Placeholder)
	}
	if got := r.ScrubString("aaaaa"); got != Placeholder {
		t.Fatalf("self-overlapping secret left fragments: got %q, want %q", got, Placeholder)
	}
	for _, encoded := range []string{
		"sk%2Flive%2bsecret",
		"sk%2flive%2Bsecret",
		"sk%252Flive%252Bsecret",
		"sk%252flive%252bsecret",
	} {
		if got := r.ScrubString("err=" + encoded); strings.Contains(got, "live") || got != "err="+Placeholder {
			t.Fatalf("percent-encoded secret leaked: in=%q got=%q", encoded, got)
		}
	}
}

func TestRedactorComposedPercentAndJSONEscapes(t *testing.T) {
	r := New("sk/live-key")
	for _, payload := range []string{
		"%5Cu0073k%2Flive-key",
		`sk\u002Flive%2Dkey`,
		`%255Cu0073k%252Flive%252Dkey`,
	} {
		got := r.ScrubString("err=" + payload)
		if strings.Contains(got, "live") || got != "err="+Placeholder {
			t.Fatalf("composed escaped secret leaked: in=%q got=%q", payload, got)
		}
	}
}

func TestRedactorQueryPlusSpaceAndMixedPercent(t *testing.T) {
	r := New("Bearer tok+/x")
	for _, payload := range []string{
		"Bearer+to%6b%2B%2Fx",
		"Bearer+tok%2b%2Fx",
		"Bearer+tok%2B/x",
	} {
		got := r.ScrubString("auth=" + payload)
		if strings.Contains(got, "tok") || got != "auth="+Placeholder {
			t.Fatalf("plus-encoded space secret leaked: in=%q got=%q", payload, got)
		}
	}
}
