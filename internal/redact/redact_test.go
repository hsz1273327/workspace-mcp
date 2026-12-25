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
