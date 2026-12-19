package security

import "testing"

func TestRedirectPrefixRejectsDoubleEncodedTraversal(t *testing.T) {
	rule, err := parseRedirectPrefixRule("https://allowed.example.com/r/")
	if err != nil {
		t.Fatalf("parseRedirectPrefixRule: %v", err)
	}
	client := &registeredOAuthClient{
		allowedRedirects:        map[string]struct{}{},
		allowedRedirectPrefixes: []redirectPrefixRule{rule},
	}

	allowed := []string{
		"https://allowed.example.com/r/callback",
		"https://allowed.example.com/r/v1/cb?foo=bar",
	}
	for _, u := range allowed {
		if !client.isRedirectURIAllowed(u) {
			t.Fatalf("expected %q to be allowed", u)
		}
	}

	rejected := []string{
		"https://allowed.example.com/r/%252e%252e/other",
		"https://allowed.example.com/r/%252E%252E/other",
		"https://allowed.example.com/r/%25252e%25252e/other",
		"https://allowed.example.com/r/%255c..%255cother",
		"https://allowed.example.com/r/./callback",
		"https://allowed.example.com/r//callback",
	}
	for _, u := range rejected {
		if client.isRedirectURIAllowed(u) {
			t.Fatalf("expected %q to be rejected", u)
		}
	}
}
