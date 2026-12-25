package netguard

import (
	"net/netip"
	"testing"
)

func TestIPClassification(t *testing.T) {
	blocked := []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"100.100.100.200",
		"fd00:ec2::254",
		"0.0.0.0",
		"::",
		"224.0.0.1",
		"fe80::1",
		"255.255.255.255",
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%s) = false, want true", raw)
		}
		if IsPrivateOrLoopbackIP(ip) {
			t.Errorf("IsPrivateOrLoopbackIP(%s) = true, want false", raw)
		}
	}

	private := []string{"127.0.0.1", "::1", "10.0.0.5", "172.16.1.2", "192.168.1.10", "fd12:3456::1"}
	for _, raw := range private {
		ip := netip.MustParseAddr(raw)
		if IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%s) = true, want false", raw)
		}
		if !IsPrivateOrLoopbackIP(ip) {
			t.Errorf("IsPrivateOrLoopbackIP(%s) = false, want true", raw)
		}
	}

	pub := netip.MustParseAddr("93.184.216.34")
	if IsBlockedIP(pub) || IsPrivateOrLoopbackIP(pub) {
		t.Errorf("public IP misclassified")
	}
}

func TestValidateBaseURLAndJoinPath(t *testing.T) {
	base, err := ValidateSideloadBaseURL("https://api.example.com/api/v1", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !IsPublicHTTPSBaseURL("https://api.example.com/api/v1") {
		t.Fatalf("expected public HTTPS true")
	}
	if IsPublicHTTPSBaseURL("https://127.0.0.1/api") {
		t.Fatalf("expected loopback HTTPS not public")
	}

	// Public HTTP rejected unless allowPrivateDNS=true
	if _, err := ValidateSideloadBaseURL("http://api.example.com/v1", false); err == nil {
		t.Fatalf("expected error for public http URL")
	}
	if _, err := ValidateSideloadBaseURL("http://internal.corp/v1", true); err != nil {
		t.Fatalf("expected allowPrivateDNS http allowed, got %v", err)
	}
	if _, err := ValidateSideloadBaseURL("http://169.254.169.254/latest", true); err == nil {
		t.Fatalf("expected metadata IP rejected even with allowPrivateDNS")
	}
	if _, err := ValidateSideloadBaseURL("https://user:pass@api.example.com/v1", false); err == nil {
		t.Fatalf("expected userinfo rejected")
	}
	if _, err := ValidateSideloadBaseURL("https://api.example.com/v1?x=1", false); err == nil {
		t.Fatalf("expected query rejected")
	}

	got, err := JoinEndpointPath(base, "/items/{id}", map[string]string{"id": "abc-123"})
	if err != nil {
		t.Fatalf("JoinEndpointPath error = %v", err)
	}
	if got.String() != "https://api.example.com/api/v1/items/abc-123" {
		t.Fatalf("got %q", got.String())
	}

	badPaths := []string{
		"/api/../admin",
		"/%2e%2e%2fadmin",
		"/foo%2fbar",
		"/foo\\bar",
		"//double",
	}
	for _, bp := range badPaths {
		if _, err := JoinEndpointPath(base, bp, nil); err == nil {
			t.Errorf("expected JoinEndpointPath(%q) to fail", bp)
		}
	}

	badParams := []string{"../admin", "a/b", "a%2fb", "a%2eb", "a\\b", ""}
	for _, param := range badParams {
		if _, err := JoinEndpointPath(base, "/items/{id}", map[string]string{"id": param}); err == nil {
			t.Errorf("expected bad path param %q to fail", param)
		}
	}
}

func TestHeadersAndOrigins(t *testing.T) {
	if _, err := NormalizeHeaderMap(map[string]string{
		"Accept": "application/json",
		"accept": "text/plain",
	}, ValidateStaticHeaderName); err == nil {
		t.Fatalf("expected case-insensitive header collision error")
	}
	if err := ValidateStaticHeaderName("Authorization"); err == nil {
		t.Fatalf("expected Authorization rejected for static headers")
	}
	if err := ValidateSecretHeaderName("Authorization"); err != nil {
		t.Fatalf("expected Authorization allowed for secret headers: %v", err)
	}
	for _, bad := range []string{"Host", "Content-Length", "Transfer-Encoding", "Connection", "Proxy-Authorization", "TE", "Upgrade"} {
		if err := ValidateSecretHeaderName(bad); err == nil {
			t.Errorf("expected reserved header %q rejected", bad)
		}
	}
	if err := ValidateHeaderValue("ok\r\nX-Injected: 1"); err == nil {
		t.Fatalf("expected CRLF header value rejected")
	}

	if got, err := StrictOrigin("https://MCP.Example.COM:443/"); err != nil || got != "https://mcp.example.com" {
		t.Fatalf("StrictOrigin() = (%q, %v)", got, err)
	}
	if _, err := StrictOrigin("https://mcp.example.com/prefix"); err == nil {
		t.Fatalf("expected StrictOrigin with path rejected")
	}
	if _, err := StrictOrigin("http://mcp.example.com"); err == nil {
		t.Fatalf("expected non-loopback http StrictOrigin rejected")
	}
	if got, err := ViewerBase("https://mcp.example.com/sub/"); err != nil || got != "https://mcp.example.com/sub" {
		t.Fatalf("ViewerBase() = (%q, %v)", got, err)
	}
}
