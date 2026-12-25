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
		{"query_escaped_lower", "q=" + lowercasePercentHex(url.QueryEscape(secret))},
		{"path_escaped", "p=" + url.PathEscape(secret)},
		{"path_escaped_lower", "p=" + lowercasePercentHex(url.PathEscape(secret))},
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
}

func TestRedactorAdjacentNonOverlappingSecretsStayDistinct(t *testing.T) {
	r := New("secret1", "secret2")
	got := r.ScrubString("secret1secret2")
	want := Placeholder + Placeholder
	if got != want {
		t.Fatalf("adjacent secrets merged unexpectedly: got %q, want %q", got, want)
	}
}
