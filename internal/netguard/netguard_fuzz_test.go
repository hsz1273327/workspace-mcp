package netguard

import (
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"testing"
)

func FuzzValidateSideloadBaseURL(f *testing.F) {
	seeds := []struct {
		raw             string
		allowPrivateDNS bool
	}{
		{"https://api.example.com/api/v1", false},
		{"https://MCP.Example.COM.:0443/ui/", false},
		{"http://127.0.0.1:8080/api", false},
		{"http://127.0.0.1./api", false},
		{"http://[::1]:80/api", false},
		{"http://[0:0:0:0:0:0:0:1]:0080", false},
		{"http://internal.corp/v1", true},
		{"http://api.example.com/v1", false},
		{"http://169.254.169.254/latest", true},
		{"https://169.254.169.254./api", true},
		{"https://[::ffff:169.254.169.254]/api", true},
		{"https://[fd00:ec2::254%25eth0]/api", true},
		{"https://[fd20:ce::254]/computeMetadata/v1/", true},
		{"https://[64:ff9b::a9fe:a9fe]/api", true},
		{"https://[2002:a9fe:a9fe::1]/api", true},
		{"https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/api", true},
		{"http://127.1/api", true},
		{"http://2130706433/api", true},
		{"http://0177.0.0.1/api", true},
		{"https://169.254.169.254../api", true},
		{"https://169.254.169.254.5/api", true},
		{"https://user:pass@api.example.com/v1", false},
		{"https://api.example.com/v1?x=1", false},
		{"https://api.example.com/v1#frag", false},
		{"https://api.example.com/a\\b", false},
		{"https://api.example.com/a%2fb", false},
		{"https://api.example.com/a/../b", false},
		{"https://api.example.com/sub*dir", false},
		{"https://api.example.com/a;b", false},
		{"https://api.example.com:/v1", false},
		{"https://example.com/\r\n", false},
		{"https://ｌｏｃａｌｈｏｓｔ/api", false},
		{"file:///etc/passwd", false},
		{"", false},
	}
	for _, s := range seeds {
		f.Add(s.raw, s.allowPrivateDNS)
	}

	f.Fuzz(func(t *testing.T, raw string, allowPrivateDNS bool) {
		u, err := ValidateSideloadBaseURL(raw, allowPrivateDNS)
		if err == nil {
			if u == nil {
				t.Fatalf("ValidateSideloadBaseURL(%q, %v) returned nil URL without error", raw, allowPrivateDNS)
			}
			if u.Scheme != "http" && u.Scheme != "https" {
				t.Fatalf("unexpected scheme %q for %q", u.Scheme, raw)
			}
			if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
				t.Fatalf("accepted URL with userinfo/query/fragment: %q", raw)
			}
			if hasControlOrSpace(raw) || strings.ContainsAny(raw, "\\?#") {
				t.Fatalf("accepted URL with forbidden raw characters: %q", raw)
			}
			canonicalHost, addr, isIP, hostErr := parseStrictHost(u.Hostname())
			if hostErr != nil {
				t.Fatalf("accepted URL with non-strict host %q: %v", u.Hostname(), hostErr)
			}
			if isIP {
				if IsBlockedIP(addr) {
					t.Fatalf("accepted blocked IP %q in %q", addr, raw)
				}
				if u.Scheme == "http" && !IsPrivateOrLoopbackIP(addr) {
					t.Fatalf("accepted non-private http IP %q in %q", addr, raw)
				}
			} else if u.Scheme == "http" && !allowPrivateDNS && !IsPrivateOrLocalHost(canonicalHost) {
				t.Fatalf("accepted public http host %q without allowPrivateDNS in %q", canonicalHost, raw)
			}
			if ep := u.EscapedPath(); ep != "" {
				if strings.Contains(ep, "//") || strings.ContainsRune(ep, '%') {
					t.Fatalf("accepted unsafe escaped path %q in %q", ep, raw)
				}
				for i := 0; i < len(ep); i++ {
					if !isSafeStaticPathByte(ep[i]) {
						t.Fatalf("accepted non-allowlisted path byte %q in %q", ep[i], raw)
					}
				}
			}
		}

		if IsPublicHTTPSBaseURL(raw) {
			pu, pErr := ValidateSideloadBaseURL(raw, false)
			if pErr != nil || pu.Scheme != "https" || IsPrivateOrLocalHost(pu.Hostname()) {
				t.Fatalf("IsPublicHTTPSBaseURL(%q) inconsistent with ValidateSideloadBaseURL", raw)
			}
		}

		if origin, oErr := StrictOrigin(raw); oErr == nil {
			if hasControlOrSpace(origin) || strings.ContainsAny(origin, "\\?#") {
				t.Fatalf("StrictOrigin(%q) produced unsafe origin %q", raw, origin)
			}
			if again, err2 := StrictOrigin(origin); err2 != nil || again != origin {
				t.Fatalf("StrictOrigin(%q) not idempotent: %q -> (%q, %v)", raw, origin, again, err2)
			}
		}

		if iOrigin, iErr := InternalStrictOrigin(raw); iErr == nil {
			if hasControlOrSpace(iOrigin) || strings.ContainsAny(iOrigin, "\\?#") {
				t.Fatalf("InternalStrictOrigin(%q) produced unsafe origin %q", raw, iOrigin)
			}
			if again, err2 := InternalStrictOrigin(iOrigin); err2 != nil || again != iOrigin {
				t.Fatalf("InternalStrictOrigin(%q) not idempotent: %q -> (%q, %v)", raw, iOrigin, again, err2)
			}
		}

		if vb, vErr := ViewerBase(raw); vErr == nil {
			if hasControlOrSpace(vb) || strings.ContainsAny(vb, "\\?#%*;'\r\n") {
				t.Fatalf("ViewerBase(%q) produced CSP-unsafe base %q", raw, vb)
			}
			if again, err2 := ViewerBase(vb); err2 != nil || again != vb {
				t.Fatalf("ViewerBase(%q) not idempotent: %q -> (%q, %v)", raw, vb, again, err2)
			}
		}
	})
}

func FuzzIPClassification(f *testing.F) {
	seeds := []string{
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"100.100.100.200",
		"100.64.0.1",
		"168.63.129.16",
		"fd00:ec2::254",
		"fd00:ec2::23",
		"fd00:ec2::254%eth0",
		"fd20:ce::254",
		"fe80::1%eth0",
		"fec0::1",
		"0.0.0.0",
		"::",
		"::1",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"64:ff9b::a9fe:a9fe",
		"64:ff9b::0a00:0001",
		"::ffff:0:a9fe:a9fe",
		"::169.254.169.254",
		"2002:a9fe:a9fe::1",
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2",
		"93.184.216.34",
		"fd00:1234::1",
		"localhost",
		"sub.localhost",
		"host.docker.internal",
		"127.1",
		"0x7f000001",
		"2130706433",
		"",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	expectedBlocked := map[string]struct{}{
		"169.254.169.254":        {},
		"::ffff:169.254.169.254": {},
		"100.100.100.200":        {},
		"100.64.0.1":             {},
		"168.63.129.16":          {},
		"fd00:ec2::254":          {},
		"fd00:ec2::23":           {},
		"fd00:ec2::254%eth0":     {},
		"fd20:ce::254":           {},
		"fe80::1%eth0":           {},
		"fec0::1":                {},
		"0.0.0.0":                {},
		"::":                     {},
		"64:ff9b::a9fe:a9fe":     {},
		"::ffff:0:a9fe:a9fe":     {},
		"::169.254.169.254":      {},
		"2002:a9fe:a9fe::1":      {},
		"2001:0000:4136:e378:8000:63bf:3fff:fdd2": {},
	}
	expectedPrivate := map[string]struct{}{
		"::1":                {},
		"127.0.0.1":          {},
		"::ffff:127.0.0.1":   {},
		"10.0.0.1":           {},
		"::ffff:10.0.0.1":    {},
		"172.16.0.1":         {},
		"192.168.1.1":        {},
		"64:ff9b::0a00:0001": {},
		"fd00:1234::1":       {},
	}

	f.Fuzz(func(t *testing.T, raw string) {
		if IsLoopbackHost(raw) && !IsPrivateOrLocalHost(raw) {
			t.Fatalf("IsLoopbackHost(%q)=true but IsPrivateOrLocalHost=false", raw)
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		blocked := IsBlockedIP(addr)
		priv := IsPrivateOrLoopbackIP(addr)
		if blocked && priv {
			t.Fatalf("IP %q classified as both blocked and private/loopback", raw)
		}
		if _, wantBlocked := expectedBlocked[raw]; wantBlocked && !blocked {
			t.Fatalf("regression seed %q must be classified as blocked", raw)
		}
		if _, wantPriv := expectedPrivate[raw]; wantPriv && (!priv || blocked) {
			t.Fatalf("regression seed %q must be classified as permitted private/loopback", raw)
		}
		norm := addr.Unmap().WithZone("")
		if blocked != IsBlockedIP(norm) {
			t.Fatalf("IsBlockedIP zone/unmap mismatch for %q vs %q", addr, norm)
		}
		if priv != IsPrivateOrLoopbackIP(norm) {
			t.Fatalf("IsPrivateOrLoopbackIP zone/unmap mismatch for %q vs %q", addr, norm)
		}
		if IsInternalListenerIP(addr) != IsInternalListenerIP(norm) {
			t.Fatalf("IsInternalListenerIP zone/unmap mismatch for %q vs %q", addr, norm)
		}
		if (norm.IsUnspecified() || norm.IsMulticast() || norm.IsLinkLocalUnicast() || norm.IsLinkLocalMulticast()) && !blocked {
			t.Fatalf("special-use IP %q must be blocked", raw)
		}
	})
}

func FuzzPathValidationAndJoin(f *testing.F) {
	f.Add("/items/{id}", "abc-123", "/api/v1/files/foo%20bar")
	f.Add("/", "a..b.png", "/api/v1/items/%E6%A8%A1%E5%9E%8B")
	f.Add("/api/../admin", "../admin", "/api/v1/%2e%2e/admin")
	f.Add("/items/%252e%252e/admin", "%250a", "/api/v1/%252e%252e/admin")
	f.Add("/foo%2fbar", "a/b", "/api/v1/foo%2fbar")
	f.Add("/foo\\bar", "a\\b", "/api/v1/a%5cb")
	f.Add("/items/", ".", "/api/v1/sub%0a")
	f.Add("//double", "..", "/api/v1/sub%3fid=1")
	f.Add("/items/{bad name}", "100%", "/api/v2/other")
	f.Add("/items/{}", "a b", "/api/v1/sub%23frag")

	base, err := url.Parse("https://api.example.com/api/v1")
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, endpointPath, paramVal, resolvedPath string) {
		if err := ValidateEndpointPath(endpointPath); err == nil {
			if len(endpointPath) > 1 && strings.HasSuffix(endpointPath, "/") {
				t.Fatalf("ValidateEndpointPath(%q) allowed trailing slash", endpointPath)
			}
			if hasControlOrSpace(endpointPath) || strings.ContainsAny(endpointPath, "%\\?#") || strings.Contains(endpointPath, "//") {
				t.Fatalf("ValidateEndpointPath(%q) allowed forbidden characters", endpointPath)
			}
		}

		if err := ValidatePathParam(paramVal); err == nil {
			if paramVal == "" || paramVal == "." || paramVal == ".." || hasControlOrSpace(paramVal) || strings.ContainsAny(paramVal, "%/\\?#") {
				t.Fatalf("ValidatePathParam(%q) allowed forbidden parameter", paramVal)
			}
		}

		if out, err := JoinEndpointPath(base, endpointPath, map[string]string{"id": paramVal}); err == nil {
			if !WithinBasePath("/api/v1", out.Path) {
				t.Fatalf("JoinEndpointPath escaped base path: %q", out.Path)
			}
			if out.RawQuery != "" || out.Fragment != "" || out.RawPath != "" {
				t.Fatalf("JoinEndpointPath leaked query/fragment/rawPath: %+v", out)
			}
		}

		if err := ValidateResolvedPath("/api/v1", resolvedPath); err == nil {
			if hasControlOrSpace(resolvedPath) || strings.Contains(strings.ToLower(resolvedPath), "%2f") {
				t.Fatalf("ValidateResolvedPath(%q) allowed control/space/encoded-slash", resolvedPath)
			}
			unescaped, uErr := url.PathUnescape(resolvedPath)
			if uErr != nil || strings.ContainsRune(unescaped, '%') {
				t.Fatalf("ValidateResolvedPath(%q) allowed invalid/nested percent-encoding", resolvedPath)
			}
			cleaned := path.Clean("/" + strings.TrimPrefix(unescaped, "/"))
			if !WithinBasePath("/api/v1", cleaned) {
				t.Fatalf("ValidateResolvedPath(%q) escaped /api/v1 via %q", resolvedPath, cleaned)
			}
		}
	})
}

func FuzzHeaderValidation(f *testing.F) {
	f.Add("Accept", "application/json")
	f.Add("User-Agent", "workspace-mcp/1.0")
	f.Add("Authorization", "Bearer token")
	f.Add("Host", "evil.example.com")
	f.Add("Proxy-Authorization", "Basic abc")
	f.Add("Proxy-Custom", "1")
	f.Add("X-Test\r\nInjected", "ok")
	f.Add("X-Custom", "ok\r\nX-Injected: 1")
	f.Add("X-Custom", "ok\x00null")
	f.Add("X-Custom", "ok\x7fdel")
	f.Add("X-Custom", "ok\tvalue")
	f.Add("", "")

	f.Fuzz(func(t *testing.T, name, value string) {
		if err := ValidateStaticHeaderName(name); err == nil {
			if secErr := ValidateSecretHeaderName(name); secErr != nil {
				t.Fatalf("static header %q rejected by ValidateSecretHeaderName: %v", name, secErr)
			}
		}
		if err := ValidateSecretHeaderName(name); err == nil {
			lower := strings.ToLower(name)
			if _, blocked := reservedOutboundHeaders[lower]; blocked || strings.HasPrefix(lower, "proxy-") {
				t.Fatalf("ValidateSecretHeaderName(%q) allowed reserved/proxy header", name)
			}
			norm, nErr := NormalizeHeaderMap(map[string]string{name: value}, ValidateSecretHeaderName)
			if nErr != nil {
				t.Fatalf("NormalizeHeaderMap failed for valid header %q: %v", name, nErr)
			}
			if got, ok := norm[http.CanonicalHeaderKey(name)]; !ok || got != value {
				t.Fatalf("NormalizeHeaderMap canonical key mismatch for %q", name)
			}
			upper := strings.ToUpper(name)
			if lower != upper {
				if _, dupErr := NormalizeHeaderMap(map[string]string{lower: value, upper: value}, nil); dupErr == nil {
					t.Fatalf("NormalizeHeaderMap allowed case-insensitive duplicate %q / %q", lower, upper)
				}
			}
		}
		if err := ValidateHeaderValue(value); err == nil {
			for _, r := range value {
				if (r < 0x20 && r != '\t') || r == 0x7f {
					t.Fatalf("ValidateHeaderValue(%q) allowed control rune %U", value, r)
				}
			}
		}
	})
}
