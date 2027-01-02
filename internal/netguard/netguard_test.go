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
		"/foo%20bar",
		"/items/%0a",
		"/items/%252e%252e/admin",
		"/items/%252fsecret",
		"/foo\\bar",
		"//double",
		"/items/{bad name}",
		"/items/{}",
		"/items/{unclosed",
		"/items/unopened}",
	}
	for _, bp := range badPaths {
		if err := ValidateEndpointPath(bp); err == nil {
			t.Errorf("expected ValidateEndpointPath(%q) to fail", bp)
		}
		if _, err := JoinEndpointPath(base, bp, nil); err == nil {
			t.Errorf("expected JoinEndpointPath(%q) to fail", bp)
		}
	}

	badParams := []string{
		"../admin", "a/b", "a%2fb", "a%2eb", "a\\b", "",
		"100%", "%0a", "%250a", "%2525250a", "%3f", "%23", "a?b", "a#b", "a b",
	}
	for _, param := range badParams {
		if err := ValidatePathParam(param); err == nil {
			t.Errorf("expected ValidatePathParam(%q) to fail", param)
		}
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
	for _, good := range []string{"Accept", "Accept-Language", "User-Agent", "X-Request-Id"} {
		if err := ValidateStaticHeaderName(good); err != nil {
			t.Errorf("expected static header %q allowed: %v", good, err)
		}
	}
	for _, bad := range []string{"Host", "Content-Length", "Transfer-Encoding", "Connection", "Keep-Alive", "Trailer", "Expect", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "TE", "Upgrade"} {
		if err := ValidateSecretHeaderName(bad); err == nil {
			t.Errorf("expected reserved header %q rejected", bad)
		}
	}
	for _, meta := range []string{"http://100.100.100.200", "http://168.63.129.16", "http://[fd00:ec2::254]", "http://[fd20:ce::254]"} {
		if _, err := InternalStrictOrigin(meta); err == nil {
			t.Errorf("expected metadata internal origin %q rejected", meta)
		}
	}
	for _, ok := range []string{"http://127.0.0.1:8080", "http://10.0.0.1:8080", "http://100.64.0.1:8080"} {
		if _, err := InternalStrictOrigin(ok); err != nil {
			t.Errorf("expected private/CGNAT internal origin %q allowed: %v", ok, err)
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

func TestJoinEndpointPathSingleEncodingAndViewerBaseStrictAllowlist(t *testing.T) {
	base, err := ValidateSideloadBaseURL("https://api.example.com/api/v1", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Raw Unicode & non-percent reserved characters must be single-encoded (never %25E4...)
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

	// ViewerBase enforces strict ASCII static-path allowlist (no %, wildcards, CSP delimiters, controls).
	for _, bad := range []string{
		"https://mcp.example.com/sub%0a",
		"https://mcp.example.com/sub%20dir",
		"https://mcp.example.com/prefix%25v1/",
		"https://mcp.example.com/sub*dir",
		"https://mcp.example.com/sub%2Adir",
		"https://mcp.example.com/sub%2adir",
		"https://mcp.example.com/a;b",
		"https://mcp.example.com/a'b",
		"https://mcp.example.com/sub%3fdir",
		"https://mcp.example.com/a%252e%252e/b",
	} {
		if _, err := ViewerBase(bad); err == nil {
			t.Errorf("expected ViewerBase(%q) to fail", bad)
		}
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

	// Single trailing-dot IP literals must still be classified as IP literals.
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

func TestStrictHostGrammarRejectsMalformedAndNumericHosts(t *testing.T) {
	badHosts := []string{
		"127.1",
		"127.0.1",
		"2130706433",
		"0x7f.0.0.1",
		"0x7f000001",
		"0177.0.0.1",
		"169.254.169.254..",
		"127.0.0.1..",
		"169.254.169.254.5",
		"api..example.com",
		".example.com",
		"-bad.example.com",
		"bad-.example.com",
		"foo.123",
		"foo.0x1a",
		"ｌｏｃａｌｈｏｓｔ",
		"１２７。０。０。１",
	}
	for _, h := range badHosts {
		if IsLoopbackHost(h) {
			t.Errorf("IsLoopbackHost(%q) = true, want false (fail-closed)", h)
		}
		if IsPrivateOrLocalHost(h) {
			t.Errorf("IsPrivateOrLocalHost(%q) = true, want false (fail-closed)", h)
		}
		rawURL := "https://" + h + "/api"
		if IsPublicHTTPSBaseURL(rawURL) {
			t.Errorf("IsPublicHTTPSBaseURL(%q) = true, want false", rawURL)
		}
		if _, err := ValidateSideloadBaseURL(rawURL, true); err == nil {
			t.Errorf("ValidateSideloadBaseURL(%q, true) succeeded, want error", rawURL)
		}
		if _, err := StrictOrigin("https://" + h); err == nil {
			t.Errorf("StrictOrigin(https://%s) succeeded, want error", h)
		}
		if _, err := ViewerBase("https://" + h); err == nil {
			t.Errorf("ViewerBase(https://%s) succeeded, want error", h)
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

func TestIPv6TransitionAndMetadataPrefixes(t *testing.T) {
	blocked := []string{
		"168.63.129.16", // Azure WireServer
		"fd20:ce::254",  // GCP IPv6 metadata
		"fec0::1",       // Deprecated IPv6 site-local
		"fec0::1%eth0",  // Zoned site-local
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2", // Teredo
		"64:ff9b::a9fe:a9fe",                      // NAT64 -> 169.254.169.254
		"64:ff9b::6464:64c8",                      // NAT64 -> 100.100.100.200
		"64:ff9b:1::1",                            // RFC 8215 local-use NAT64
		"::ffff:0:a9fe:a9fe",                      // IPv4-translated -> 169.254.169.254
		"::169.254.169.254",                       // IPv4-compatible -> 169.254.169.254
		"2002:a9fe:a9fe::1",                       // 6to4 -> 169.254.169.254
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
		"::1",                // Loopback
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
	for _, rawURL := range []string{
		"https://168.63.129.16/machine",
		"https://[fd20:ce::254]/computeMetadata/v1/",
		"https://[64:ff9b::a9fe:a9fe]/api",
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

func TestValidateResolvedPathSingleLayerOnly(t *testing.T) {
	// Valid single-layer percent-encoded remote redirect paths inside basePath succeed.
	for _, okPath := range []string{
		"/api/v1/files/foo%20bar",
		"/api/v1/items/%E6%A8%A1%E5%9E%8B",
	} {
		if err := ValidateResolvedPath("/api/v1", okPath); err != nil {
			t.Errorf("ValidateResolvedPath(/api/v1, %q) error = %v", okPath, err)
		}
	}
	// Nested percent-encoding, encoded controls/delimiters/traversal, or basePath escapes fail.
	for _, bad := range []string{
		"/api/v1/files/foo%2520bar",
		"/api/v1/%252e%252e/admin",
		"/api/v1/%2e%2e/admin",
		"/api/v1/sub%0a",
		"/api/v1/sub%09",
		"/api/v1/sub%3fid=1",
		"/api/v1/sub%23frag",
		"/api/v1/a%5cb",
		"/api/v1/foo%2fbar",
		"/api/v1/foo%2Fbar",
		"/api/v2/other",
	} {
		if err := ValidateResolvedPath("/api/v1", bad); err == nil {
			t.Errorf("ValidateResolvedPath(/api/v1, %q) succeeded, want error", bad)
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

func TestTrailingColonEmptyPortRejected(t *testing.T) {
	for _, raw := range []string{
		"https://example.com:/api",
		"http://127.0.0.1:/api",
		"https://[::1]:/api",
	} {
		if _, err := ValidateSideloadBaseURL(raw, false); err == nil {
			t.Errorf("ValidateSideloadBaseURL(%q) succeeded, want error", raw)
		}
		if _, err := StrictOrigin(raw); err == nil {
			t.Errorf("StrictOrigin(%q) succeeded, want error", raw)
		}
		if _, err := ViewerBase(raw); err == nil {
			t.Errorf("ViewerBase(%q) succeeded, want error", raw)
		}
	}
}

func TestIPv6CloudMetadataAndReservedRanges(t *testing.T) {
	blocked := []string{
		"fd00:ec2::23",  // AWS ECS IPv6 task metadata
		"fd00:ec2::254", // AWS IPv6 IMDS
		"fd00:ec2::1",
		"fd20:ce::254", // GCP IPv6 metadata
		"fd20:ce::1",
		"2001:2::1",  // RFC 5180 Benchmarking
		"2001:10::1", // RFC 4843 ORCHID
		"2001:20::1", // RFC 7343 ORCHIDv2
		"3fff::1",    // RFC 9637 Documentation
		"5f00::1",    // RFC 9602 SRv6 SIDs
	}
	for _, raw := range blocked {
		ip := netip.MustParseAddr(raw)
		if !IsBlockedIP(ip) {
			t.Fatalf("expected IsBlockedIP(%s)=true", raw)
		}
		if IsPrivateOrLoopbackIP(ip) {
			t.Fatalf("expected IsPrivateOrLoopbackIP(%s)=false", raw)
		}
	}
	for _, rawURL := range []string{
		"http://[fd00:ec2::23]/v4",
		"https://[fd00:ec2::23]/v4",
		"http://[fd20:ce::1]/computeMetadata/v1/",
		"https://[3fff::1]/api",
		"https://[5f00::1]/api",
	} {
		if _, err := ValidateSideloadBaseURL(rawURL, true); err == nil {
			t.Fatalf("expected ValidateBaseURL(%q) to fail", rawURL)
		}
	}
	// Non-metadata ULA remains allowed as private IP.
	ula := netip.MustParseAddr("fd00:1234::1")
	if IsBlockedIP(ula) || !IsPrivateOrLoopbackIP(ula) {
		t.Fatalf("expected non-metadata ULA %s to be private and unblocked", ula)
	}
}

func TestValidatePathParamAllowsDoubleDotInFilename(t *testing.T) {
	if err := ValidatePathParam("a..b.png"); err != nil {
		t.Fatalf("expected valid identifier a..b.png to be allowed, got: %v", err)
	}
	for _, bad := range []string{".", ".."} {
		if err := ValidatePathParam(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestValidateEndpointPathTrailingSlashAndBaseURL(t *testing.T) {
	base, err := ValidateSideloadBaseURL("https://example.com/api/", false)
	if err != nil {
		t.Fatalf("ValidateSideloadBaseURL trailing slash: %v", err)
	}
	if err := ValidateEndpointPath(""); err != nil {
		t.Fatalf("expected ValidateEndpointPath(\"\") to allow empty path: %v", err)
	}
	if err := ValidateEndpointPath("/items/"); err == nil {
		t.Fatalf("expected ValidateEndpointPath(/items/) to reject trailing slash")
	}
	if _, err := JoinEndpointPath(base, "/items/", nil); err == nil {
		t.Fatalf("expected JoinEndpointPath(/items/) to reject trailing slash")
	}
	got, err := JoinEndpointPath(base, "/items", nil)
	if err != nil || got.Path != "/api/items" {
		t.Fatalf("JoinEndpointPath(/items) = (%v, %v), want /api/items", got, err)
	}
	gotRoot, err := JoinEndpointPath(base, "/", nil)
	if err != nil || gotRoot.Path != "/api" {
		t.Fatalf("JoinEndpointPath(/) = (%v, %v), want /api", gotRoot, err)
	}
	if _, err := NormalizeHeaderMap(map[string]string{"Accept": "application/json"}, nil); err == nil {
		t.Fatalf("expected NormalizeHeaderMap with nil validator to fail closed")
	}
	if _, err := NormalizeHeaderMap(nil, nil); err == nil {
		t.Fatalf("expected NormalizeHeaderMap(nil, nil) to fail closed")
	}
	if err := ValidateHeaderValue("ok\tvalue"); err != nil {
		t.Fatalf("expected horizontal tab in header value to be allowed: %v", err)
	}
	if err := ValidateHeaderValue("bad\r\nvalue"); err == nil {
		t.Fatalf("expected CRLF in header value to be rejected")
	}
}
