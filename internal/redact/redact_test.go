package redact

import (
	"encoding/base64"
	"net/url"
	"strings"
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
