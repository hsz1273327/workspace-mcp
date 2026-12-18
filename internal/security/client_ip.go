package security

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIPResolver extracts the real client IP address from an incoming HTTP request
// while preventing X-Forwarded-For / CF-Connecting-IP spoofing from untrusted callers.
// Forwarded headers are inspected ONLY when the direct TCP peer (r.RemoteAddr) falls
// within one of the configured trusted proxy CIDRs or IP addresses.
type ClientIPResolver struct {
	trustedPrefixes []netip.Prefix
	header          string
}

// NewClientIPResolver compiles a list of trusted proxy IPs or CIDRs and an optional
// client IP header name (defaulting to "X-Forwarded-For" when trustedProxies is non-empty).
func NewClientIPResolver(trustedProxies []string, clientIPHeader string) (*ClientIPResolver, error) {
	prefixes := make([]netip.Prefix, 0, len(trustedProxies))
	for _, raw := range trustedProxies {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted_proxies CIDR %q: %w", entry, err)
			}
			prefixes = append(prefixes, p.Masked())
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted_proxies IP %q: %w", entry, err)
			}
			addr = addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}

	header := strings.TrimSpace(clientIPHeader)
	if strings.ContainsAny(header, "\r\n \t") {
		return nil, fmt.Errorf("invalid client_ip_header %q", clientIPHeader)
	}
	if header == "" && len(prefixes) > 0 {
		header = "X-Forwarded-For"
	}

	return &ClientIPResolver{
		trustedPrefixes: prefixes,
		header:          header,
	}, nil
}

// ClientIP returns the canonical client IP string for rate limiting and audit logging.
func (r *ClientIPResolver) ClientIP(req *http.Request) string {
	if req == nil {
		return ""
	}
	peerRaw := extractRemoteHost(req.RemoteAddr)
	peerAddr, peerOK := parseCanonicalAddr(peerRaw)
	peerStr := peerRaw
	if peerOK {
		peerStr = peerAddr.String()
	}

	if r == nil || len(r.trustedPrefixes) == 0 || !peerOK || !r.isTrusted(peerAddr) {
		return peerStr
	}

	values := req.Header.Values(r.header)
	if len(values) == 0 {
		return peerStr
	}

	if strings.EqualFold(r.header, "X-Forwarded-For") {
		parts := strings.Split(strings.Join(values, ","), ",")
		var leftmostValid netip.Addr
		hasValid := false
		// Walk right-to-left: skip hops that belong to trusted proxies and return the
		// first untrusted client IP appended by our trusted edge.
		for i := len(parts) - 1; i >= 0; i-- {
			addr, ok := parseCanonicalAddr(parts[i])
			if !ok {
				// Stop walking left on malformed entries so attacker-supplied left hops cannot be trusted.
				break
			}
			leftmostValid = addr
			hasValid = true
			if !r.isTrusted(addr) {
				return addr.String()
			}
		}
		if hasValid {
			//Why: When every valid hop belongs to trusted_proxies, return the leftmost
			// valid hop (originating client) instead of the rightmost edge proxy so clients
			// behind nested trusted proxies do not collapse into a single rate-limit bucket.
			return leftmostValid.String()
		}
		return peerStr
	}

	// Single-IP header (e.g. CF-Connecting-IP, X-Real-IP, True-Client-IP).
	// Inspect from the last header value backwards in case a proxy appended a new header line.
	for i := len(values) - 1; i >= 0; i-- {
		candidate := strings.TrimSpace(values[i])
		if candidate == "" {
			continue
		}
		if idx := strings.LastIndexByte(candidate, ','); idx >= 0 {
			// If a proxy folded multiple header values with commas, prefer the rightmost proxy-appended IP.
			candidate = candidate[idx+1:]
		}
		if addr, ok := parseCanonicalAddr(candidate); ok {
			return addr.String()
		}
	}
	return peerStr
}

func (r *ClientIPResolver) isTrusted(addr netip.Addr) bool {
	for _, p := range r.trustedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func extractRemoteHost(remoteAddr string) string {
	trimmed := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(trimmed); err == nil && host != "" {
		return host
	}
	return strings.Trim(trimmed, "[]")
}

func parseCanonicalAddr(raw string) (netip.Addr, bool) {
	trimmed := strings.TrimSpace(strings.Trim(raw, "[]"))
	if trimmed == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
