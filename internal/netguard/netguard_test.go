package netguard

import (
	"net/netip"
	"net/url"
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

func TestJoinEndpointPathSingleEncodingAndViewerBaseEscaping(t *testing.T) {
	base, err := ValidateSideloadBaseURL("https://api.example.com/api/v1", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Unicode & reserved characters must be single-encoded (never %25E4...)
	got, err := JoinEndpointPath(base, "/items/{name}", map[string]string{"name": "模型!('a,b)[1]"})
	if err != nil {
		t.Fatalf("JoinEndpointPath unicode error = %v", err)
	}
	if got.Path != "/api/v1/items/模型!('a,b)[1]" {
		t.Fatalf("unexpected decoded Path: %q", got.Path)
	}
	if got.String() == "" || containsDoublePercent(got.String()) {
		t.Fatalf("double-encoded URL detected: %q", got.String())
	}

	// ViewerBase rejects percent-encoded newline/space and preserves escaped form
	for _, bad := range []string{
		"https://mcp.example.com/sub%0a",
		"https://mcp.example.com/sub%20dir",
	} {
		if _, err := ViewerBase(bad); err == nil {
			t.Errorf("expected ViewerBase(%q) to reject encoded control/space", bad)
		}
	}
	vb, err := ViewerBase("https://mcp.example.com/prefix%25v1/")
	if err != nil {
		t.Fatalf("ViewerBase(%%25) error = %v", err)
	}
	if vb != "https://mcp.example.com/prefix%25v1" {
		t.Fatalf("ViewerBase(%%25) = %q, want escaped form", vb)
	}
}

func containsDoublePercent(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' && s[i+1] == '2' && s[i+2] == '5' {
			return true
		}
	}
	return false
}

func TestZonedIPv6AndTrailingDotIPLiterals(t *testing.T) {
	if !IsBlockedIP(netip.MustParseAddr("fd00:ec2::254%eth0")) {
		t.Fatalf("expected zoned AWS IPv6 IMDS to be blocked")
	}
	if !IsBlockedIP(netip.MustParseAddr("fe80::1%eth0")) {
		t.Fatalf("expected zoned link-local IPv6 to be blocked")
	}
	if !IsPrivateOrLoopbackIP(netip.MustParseAddr("fd00::1%eth0")) {
		t.Fatalf("expected zoned ULA IPv6 to be classified as private")
	}
	if IsPrivateOrLoopbackIP(netip.MustParseAddr("fd00:ec2::254%eth0")) {
		t.Fatalf("expected zoned blocked IPv6 not to be classified as permitted private IP")
	}
	if _, err := ValidateSideloadBaseURL("https://[fd00:ec2::254%25eth0]/api", false); err == nil {
		t.Fatalf("expected zoned blocked IPv6 base URL to be rejected")
	}

	// Trailing-dot IP literals must not bypass IP classification.
	for _, raw := range []string{
		"https://169.254.169.254./api",
		"http://169.254.169.254./api",
	} {
		if _, err := ValidateSideloadBaseURL(raw, true); err == nil {
			t.Fatalf("expected trailing-dot blocked IP %q to be rejected", raw)
		}
		if IsPublicHTTPSBaseURL(raw) {
			t.Fatalf("expected IsPublicHTTPSBaseURL(%q) = false", raw)
		}
	}
	if IsPublicHTTPSBaseURL("https://127.0.0.1./api") {
		t.Fatalf("expected trailing-dot loopback IP not to be public HTTPS")
	}
	if _, err := ValidateSideloadBaseURL("http://127.0.0.1./api", false); err != nil {
		t.Fatalf("expected trailing-dot loopback http:// to be permitted, got %v", err)
	}
}

func TestIPv6TransitionPrefixes(t *testing.T) {
	blocked := []string{
		"64:ff9b::a9fe:a9fe", // NAT64 well-known -> 169.254.169.254
		"64:ff9b::6464:64c8", // NAT64 well-known -> 100.100.100.200
		"64:ff9b:1::1",       // RFC 8215 local-use NAT64
		"::ffff:0:a9fe:a9fe", // IPv4-translated -> 169.254.169.254
		"::169.254.169.254",  // IPv4-compatible -> 169.254.169.254
		"2002:a9fe:a9fe::1",  // 6to4 -> 169.254.169.254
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
	privateTransition := []string{
		"64:ff9b::0a00:0001", // NAT64 -> 10.0.0.1
		"64:ff9b::c0a8:0101", // NAT64 -> 192.168.1.1
		"::1",                // Loopback must remain permitted private/loopback
	}
	for _, raw := range privateTransition {
		ip := netip.MustParseAddr(raw)
		if IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%s) = true, want false", raw)
		}
		if !IsPrivateOrLoopbackIP(ip) {
			t.Errorf("IsPrivateOrLoopbackIP(%s) = false, want true", raw)
		}
	}
	if _, err := ValidateSideloadBaseURL("https://[64:ff9b::a9fe:a9fe]/api", false); err == nil {
		t.Fatalf("expected NAT64 metadata base URL to be rejected")
	}
}

func TestAzureWireServerBlocked(t *testing.T) {
	ip := netip.MustParseAddr("168.63.129.16")
	if !IsBlockedIP(ip) {
		t.Fatalf("expected Azure WireServer 168.63.129.16 to be blocked")
	}
	if _, err := ValidateSideloadBaseURL("https://168.63.129.16/machine", false); err == nil {
		t.Fatalf("expected Azure WireServer URL to be rejected")
	}
}

func TestGCPMetadataViewerBaseWildcardAndEndpointPercentEncoding(t *testing.T) {
	// GCP IPv6 metadata fd20:ce::254 must be blocked.
	if !IsBlockedIP(netip.MustParseAddr("fd20:ce::254")) {
		t.Fatalf("expected GCP IPv6 metadata fd20:ce::254 to be blocked")
	}
	if _, err := ValidateSideloadBaseURL("https://[fd20:ce::254]/computeMetadata/v1/", false); err == nil {
		t.Fatalf("expected GCP IPv6 metadata URL to be rejected")
	}

	// ViewerBase must reject literal and percent-encoded wildcards and CSP delimiters in path.
	for _, bad := range []string{
		"https://mcp.example.com/sub*dir",
		"https://mcp.example.com/sub%2Adir",
		"https://mcp.example.com/sub%2adir",
		"https://mcp.example.com/a;b",
		"https://mcp.example.com/a'b",
	} {
		if _, err := ViewerBase(bad); err == nil {
			t.Fatalf("expected ViewerBase(%q) to fail", bad)
		}
	}

	// JoinEndpointPath must not double-encode valid percent-encoded segments like %20.
	base, err := ValidateSideloadBaseURL("https://api.example.com/v1", false)
	if err != nil {
		t.Fatal(err)
	}
	joined, err := JoinEndpointPath(base, "/files/foo%20bar", nil)
	if err != nil {
		t.Fatalf("JoinEndpointPath(/files/foo%%20bar) error = %v", err)
	}
	want := "https://api.example.com/v1/files/foo%20bar"
	if got := joined.String(); got != want {
		t.Fatalf("JoinEndpointPath double-encoded: got %q, want %q", got, want)
	}
}

func TestIPv6SiteLocalAndTeredoBlocked(t *testing.T) {
	for _, raw := range []string{"fec0::1", "fec0::1%eth0", "2001:0000:4136:e378:8000:63bf:3fff:fdd2"} {
		ip := netip.MustParseAddr(raw)
		if !IsBlockedIP(ip) {
			t.Errorf("IsBlockedIP(%s) = false, want true", raw)
		}
		if IsPrivateOrLoopbackIP(ip) {
			t.Errorf("IsPrivateOrLoopbackIP(%s) = true, want false", raw)
		}
	}
	for _, rawURL := range []string{
		"https://[fec0::1]/api",
		"https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/api",
	} {
		for _, allowPriv := range []bool{false, true} {
			if _, err := ValidateSideloadBaseURL(rawURL, allowPriv); err == nil {
				t.Errorf("ValidateSideloadBaseURL(%q, allowPrivateDNS=%v) succeeded, want error", rawURL, allowPriv)
			}
		}
	}
}

func TestPathParamAndViewerBaseRejectMultiLayerPercentSmuggling(t *testing.T) {
	for _, bad := range []string{
		"%0a", "%250a", "%2525250a",
		"%3f", "%2525253f",
		"%23", "%25252523",
		"%252e%252e", "%252f", "a%0ab",
	} {
		if err := ValidatePathParam(bad); err == nil {
			t.Errorf("ValidatePathParam(%q) succeeded, want error", bad)
		}
	}
	for _, badPath := range []string{
		"/v1/%2525250a",
		"/v1/%2525250d",
		"/v1/%2525252e%2525252e",
	} {
		if _, err := ValidateUnescapedPath(badPath); err == nil {
			t.Errorf("ValidateUnescapedPath(%q) succeeded, want error", badPath)
		}
	}
	for _, badURL := range []string{
		"https://mcp.example.com/sub%250a",
		"https://mcp.example.com/sub%2525250a",
		"https://mcp.example.com/a%252e%252e/b",
		"https://mcp.example.com/a%252fb",
		"https://mcp.example.com/%252a",
		"https://mcp.example.com/%253b",
		"https://mcp.example.com/%2527",
	} {
		if _, err := ViewerBase(badURL); err == nil {
			t.Errorf("ViewerBase(%q) succeeded, want error", badURL)
		}
	}
	for _, badBase := range []string{
		"https://api.example.com/v1%0a",
		"https://api.example.com/v1%0d",
		"https://api.example.com/v1%09",
		"https://api.example.com/v1/%252f",
		"https://api.example.com/v1/%252e%252e",
		"https://api.example.com/v1/%2525250a",
	} {
		if _, err := ValidateSideloadBaseURL(badBase, false); err == nil {
			t.Errorf("ValidateSideloadBaseURL(%q) succeeded, want error", badBase)
		}
	}
}

func TestLegacyNumericIPv4HostClassificationAndRejection(t *testing.T) {
	legacyLoopbacks := []string{"127.1", "127.0.1", "2130706433", "0x7f.0.0.1", "0x7f000001", "0177.0.0.1"}
	for _, h := range legacyLoopbacks {
		if !IsLoopbackHost(h) {
			t.Errorf("IsLoopbackHost(%q) = false, want true", h)
		}
		if !IsPrivateOrLocalHost(h) {
			t.Errorf("IsPrivateOrLocalHost(%q) = false, want true", h)
		}
		rawURL := "https://" + h + "/api"
		if IsPublicHTTPSBaseURL(rawURL) {
			t.Errorf("IsPublicHTTPSBaseURL(%q) = true, want false", rawURL)
		}
		if _, err := ValidateSideloadBaseURL(rawURL, false); err == nil {
			t.Errorf("ValidateSideloadBaseURL(%q, false) succeeded, want error", rawURL)
		}
	}
}

func TestNonASCIIHostRejectedFailClosed(t *testing.T) {
	for _, rawURL := range []string{
		"https://ｌｏｃａｌｈｏｓｔ/api",
		"https://１２７。０。０。１/api",
	} {
		if IsPublicHTTPSBaseURL(rawURL) {
			t.Errorf("IsPublicHTTPSBaseURL(%q) = true, want false", rawURL)
		}
		if _, err := ValidateSideloadBaseURL(rawURL, false); err == nil {
			t.Errorf("ValidateSideloadBaseURL(%q, false) succeeded, want error", rawURL)
		}
	}
}

func TestJoinEndpointPathBlocksComposedPercentSequence(t *testing.T) {
	base, err := url.Parse("https://api.example.com/v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := JoinEndpointPath(base, "/{a}{b}", map[string]string{"a": "%", "b": "0a"}); err == nil {
		t.Fatalf("expected adjacent placeholder percent-sequence %%0a to be rejected")
	}
	if _, err := JoinEndpointPath(base, "/{a}3f", map[string]string{"a": "%"}); err == nil {
		t.Fatalf("expected placeholder+literal percent-sequence %%3f to be rejected")
	}
}

func TestR16LiteralPercentEncodedDelimitersAndOriginCanonicalization(t *testing.T) {
	base, err := url.Parse("https://api.example.com/v1")
	if err != nil {
		t.Fatal(err)
	}
	// Encoded literal '%' in template and literal '%' in path param must remain valid.
	if _, err := JoinEndpointPath(base, "/prefix%25v1/{p}", map[string]string{"p": "100%"}); err != nil {
		t.Fatalf("expected literal %% in template/param to succeed, got %v", err)
	}
	// Percent-encoded query/fragment delimiters must be rejected everywhere.
	for _, bad := range []string{"/items%3fid=1", "/items%23frag", "/items%253fid=1"} {
		if err := ValidateEndpointPath(bad); err == nil && ValidateResolvedPath("/v1", "/v1"+bad) == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
	if _, err := ViewerBase("https://mcp.example.com/sub%3fdir"); err == nil {
		t.Fatalf("expected ViewerBase to reject %%3f")
	}
	if err := ValidateResolvedPath("/api", "/api/sub%23frag"); err == nil {
		t.Fatalf("expected ValidateResolvedPath to reject %%23")
	}
	// Origin canonicalization and non-canonical numeric IPv4 rejection.
	for _, badOrigin := range []string{"http://2130706433", "http://0177.0.0.1", "https://0x7f000001"} {
		if _, err := StrictOrigin(badOrigin); err == nil {
			t.Fatalf("expected StrictOrigin to reject non-canonical numeric IPv4 %q", badOrigin)
		}
		if _, err := ViewerBase(badOrigin); err == nil {
			t.Fatalf("expected ViewerBase to reject non-canonical numeric IPv4 %q", badOrigin)
		}
	}
	gotIPv6, err := StrictOrigin("http://[0:0:0:0:0:0:0:1]:0080")
	if err != nil || gotIPv6 != "http://[::1]" {
		t.Fatalf("StrictOrigin expanded IPv6 + leading-zero default port = %q, %v; want http://[::1]", gotIPv6, err)
	}
	gotDot, err := ViewerBase("https://MCP.Example.COM.:0443/ui/")
	if err != nil || gotDot != "https://mcp.example.com/ui" {
		t.Fatalf("ViewerBase trailing dot + default port = %q, %v; want https://mcp.example.com/ui", gotDot, err)
	}
}
