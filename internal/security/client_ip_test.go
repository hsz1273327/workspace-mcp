package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIPResolverTrustBoundaries(t *testing.T) {
	// 1. Default (empty trusted_proxies) MUST ignore spoofed XFF / CF-Connecting-IP headers.
	defRes, err := NewClientIPResolver(nil, "")
	if err != nil {
		t.Fatalf("NewClientIPResolver(nil): %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	req.RemoteAddr = "198.51.100.20:43210"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("CF-Connecting-IP", "203.0.113.88")
	if got := defRes.ClientIP(req); got != "198.51.100.20" {
		t.Fatalf("expected direct peer IP when trusted_proxies empty, got %q", got)
	}

	// 2. Trusted CIDR with default X-Forwarded-For parses right-to-left skipping trusted hops.
	xffRes, err := NewClientIPResolver([]string{"172.16.0.0/12", "127.0.0.1"}, "")
	if err != nil {
		t.Fatalf("NewClientIPResolver(XFF): %v", err)
	}
	reqTrusted := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	reqTrusted.RemoteAddr = "172.18.0.5:55555"
	reqTrusted.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.42, 172.18.0.2")
	if got := xffRes.ClientIP(reqTrusted); got != "203.0.113.42" {
		t.Fatalf("expected right-to-left untrusted hop 203.0.113.42, got %q", got)
	}

	// Multiple X-Forwarded-For headers: attacker spoofed first header, proxy appended second.
	reqMulti := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	reqMulti.RemoteAddr = "172.18.0.5:55556"
	reqMulti.Header.Add("X-Forwarded-For", "1.1.1.1")
	reqMulti.Header.Add("X-Forwarded-For", "203.0.113.55, 172.18.0.2")
	if got := xffRes.ClientIP(reqMulti); got != "203.0.113.55" {
		t.Fatalf("expected multi-header XFF to pick proxy-appended 203.0.113.55, got %q", got)
	}

	// Untrusted peer spoofing XFF must still be ignored.
	reqUntrusted := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	reqUntrusted.RemoteAddr = "198.51.100.7:12345"
	reqUntrusted.Header.Set("X-Forwarded-For", "203.0.113.42")
	if got := xffRes.ClientIP(reqUntrusted); got != "198.51.100.7" {
		t.Fatalf("expected untrusted peer IP 198.51.100.7, got %q", got)
	}

	// 3. Cloudflare Tunnel CF-Connecting-IP with IPv4-mapped IPv6 peer address.
	cfRes, err := NewClientIPResolver([]string{"172.16.0.0/12"}, "CF-Connecting-IP")
	if err != nil {
		t.Fatalf("NewClientIPResolver(CF): %v", err)
	}
	reqCF := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)
	reqCF.RemoteAddr = "[::ffff:172.18.0.9]:54321"
	reqCF.Header.Set("CF-Connecting-IP", "203.0.113.77")
	if got := cfRes.ClientIP(reqCF); got != "203.0.113.77" {
		t.Fatalf("expected CF-Connecting-IP 203.0.113.77, got %q", got)
	}

	// Malformed header value falls back safely to canonical peer IP.
	reqBadHdr := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)
	reqBadHdr.RemoteAddr = "172.18.0.9:54321"
	reqBadHdr.Header.Set("CF-Connecting-IP", "not-an-ip-spoof")
	if got := cfRes.ClientIP(reqBadHdr); got != "172.18.0.9" {
		t.Fatalf("expected fallback to peer IP 172.18.0.9 on malformed header, got %q", got)
	}

	// Comma-folded single-IP header (attacker spoofed left, proxy appended right) must pick rightmost IP.
	reqFolded := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)
	reqFolded.RemoteAddr = "172.18.0.9:54322"
	reqFolded.Header.Set("CF-Connecting-IP", "9.9.9.9, 203.0.113.88")
	if got := cfRes.ClientIP(reqFolded); got != "203.0.113.88" {
		t.Fatalf("expected rightmost folded CF-Connecting-IP 203.0.113.88, got %q", got)
	}

	// Malformed hop in XFF stops walking left so spoofed left-side IP is never trusted.
	reqMalformedXFF := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	reqMalformedXFF.RemoteAddr = "172.18.0.5:55557"
	reqMalformedXFF.Header.Set("X-Forwarded-For", "1.1.1.1, garbage-hop, 172.18.0.2")
	if got := xffRes.ClientIP(reqMalformedXFF); got != "172.18.0.2" {
		t.Fatalf("expected XFF parser to stop at malformed hop and return 172.18.0.2, got %q", got)
	}

	// 4. Invalid CIDR/IP rejected at construction time.
	if _, err := NewClientIPResolver([]string{"not-a-cidr/99"}, ""); err == nil {
		t.Fatal("expected invalid CIDR error")
	}
}
