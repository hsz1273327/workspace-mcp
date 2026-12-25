package netguard

import (
	"fmt"
	"net/netip"
	"strings"
)

var (
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),        // "This" network / unspecified
		netip.MustParsePrefix("100.64.0.0/10"),    // Shared address space / CGNAT (includes Alibaba 100.100.100.200)
		netip.MustParsePrefix("168.63.129.16/32"), // Azure WireServer / host-service endpoint
		netip.MustParsePrefix("169.254.0.0/16"),   // IPv4 link-local & AWS/GCP/Azure metadata
		netip.MustParsePrefix("192.0.0.0/24"),     // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),     // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),    // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"),  // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),   // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),      // Multicast
		netip.MustParsePrefix("240.0.0.0/4"),      // Reserved / broadcast
		netip.MustParsePrefix("::/128"),           // Unspecified IPv6
		netip.MustParsePrefix("100::/64"),         // Discard-Only
		netip.MustParsePrefix("2001:2::/48"),      // IPv6 Benchmarking (RFC 5180)
		netip.MustParsePrefix("2001:10::/28"),     // ORCHID (RFC 4843, deprecated)
		netip.MustParsePrefix("2001:20::/28"),     // ORCHIDv2 (RFC 7343)
		netip.MustParsePrefix("2001:db8::/32"),    // Documentation
		netip.MustParsePrefix("2001::/32"),        // Teredo IPv6 tunneling (embeds IPv4)
		netip.MustParsePrefix("3fff::/20"),        // IPv6 Documentation (RFC 9637)
		netip.MustParsePrefix("5f00::/16"),        // SRv6 SIDs (RFC 9602)
		netip.MustParsePrefix("fe80::/10"),        // IPv6 link-local
		netip.MustParsePrefix("fec0::/10"),        // Deprecated IPv6 site-local
		netip.MustParsePrefix("ff00::/8"),         // IPv6 multicast
		netip.MustParsePrefix("fd00:ec2::/64"),    // AWS IPv6 IMDS & ECS task metadata (e.g. fd00:ec2::254, fd00:ec2::23)
		netip.MustParsePrefix("fd20:ce::/64"),     // GCP IPv6 metadata range
		netip.MustParsePrefix("64:ff9b:1::/48"),   // RFC 8215 local-use NAT64
	}
	nat64WellKnownPrefix = netip.MustParsePrefix("64:ff9b::/96")
	ipv4TranslatedPrefix = netip.MustParsePrefix("::ffff:0:0:0/96")
	ipv4CompatiblePrefix = netip.MustParsePrefix("::/96")
	sixToFourPrefix      = netip.MustParsePrefix("2002::/16")
	privatePrefixes      = []netip.Prefix{
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
	}
)

// IsBlockedIP reports whether addr is unconditionally forbidden for outbound
// connections (cloud metadata, link-local, multicast, unspecified, reserved).
// Why: Unmapping IPv4-in-IPv6 and stripping IPv6 zones first prevents
// ::ffff:169.254.169.254 and zoned IPv6 (e.g. fd00:ec2::254%eth0) bypasses,
// because netip.Prefix.Contains returns false for zoned addresses.
func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if embedded, ok := extractEmbeddedIPv4(addr); ok {
		return IsBlockedIP(embedded)
	}
	return false
}

// IsPrivateOrLoopbackIP reports whether addr is a permitted loopback, RFC1918,
// or non-metadata ULA address (excluding all unconditionally blocked IPs).
func IsPrivateOrLoopbackIP(addr netip.Addr) bool {
	if IsBlockedIP(addr) {
		return false
	}
	addr = addr.Unmap().WithZone("")
	for _, p := range privatePrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	if embedded, ok := extractEmbeddedIPv4(addr); ok {
		return IsPrivateOrLoopbackIP(embedded)
	}
	return false
}

// extractEmbeddedIPv4 extracts the embedded IPv4 address from IPv6 transition
// prefixes (NAT64 64:ff9b::/96, IPv4-translated ::ffff:0:0:0/96, deprecated
// IPv4-compatible ::/96 excluding :: and ::1, and 6to4 2002::/16).
// Why: On NAT64/dual-stack networks, transition addresses can route to IPv4
// metadata or RFC1918 targets unless classified with the same IPv4 rules.
func extractEmbeddedIPv4(addr netip.Addr) (netip.Addr, bool) {
	if !addr.Is6() {
		return netip.Addr{}, false
	}
	a16 := addr.As16()
	switch {
	case nat64WellKnownPrefix.Contains(addr), ipv4TranslatedPrefix.Contains(addr):
		return netip.AddrFrom4([4]byte{a16[12], a16[13], a16[14], a16[15]}), true
	case ipv4CompatiblePrefix.Contains(addr):
		if addr.IsUnspecified() || addr.IsLoopback() {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte{a16[12], a16[13], a16[14], a16[15]}), true
	case sixToFourPrefix.Contains(addr):
		return netip.AddrFrom4([4]byte{a16[2], a16[3], a16[4], a16[5]}), true
	default:
		return netip.Addr{}, false
	}
}

// parseStrictHost validates and canonicalizes a host using a strict allowlist
// grammar: either a canonical IP literal accepted by netip.ParseAddr or a
// pure-ASCII RFC 1123 DNS name with no empty labels and a non-numeric final
// label (WHATWG URL / RFC 3986 rule).
// Why: Enforcing a strict host grammar in one place eliminates all legacy
// numeric/octal/hex IPv4 shorthand (e.g. 2130706433, 0177.0.0.1, 127.1),
// >4-label numeric hosts (e.g. 169.254.169.254.5), double-trailing-dot hosts
// (e.g. 169.254.169.254..), and non-ASCII IDNA homoglyphs fail-closed.
func parseStrictHost(raw string) (canonical string, addr netip.Addr, isIP bool, err error) {
	if raw == "" {
		return "", netip.Addr{}, false, fmt.Errorf("netguard: URL host must not be empty")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", netip.Addr{}, false, fmt.Errorf("netguard: host %q contains non-ASCII or control characters", raw)
		}
	}
	if strings.HasSuffix(raw, "..") {
		return "", netip.Addr{}, false, fmt.Errorf("netguard: host %q has empty trailing label", raw)
	}
	h := strings.ToLower(strings.TrimSuffix(raw, "."))
	if h == "" {
		return "", netip.Addr{}, false, fmt.Errorf("netguard: URL host must not be empty")
	}
	if parsed, parseErr := netip.ParseAddr(h); parseErr == nil {
		unmapped := parsed.Unmap().WithZone("")
		return unmapped.String(), parsed, true, nil
	}
	if err := validateRFC1123Hostname(h); err != nil {
		return "", netip.Addr{}, false, fmt.Errorf("netguard: invalid host %q: %w", raw, err)
	}
	return h, netip.Addr{}, false, nil
}

func validateRFC1123Hostname(h string) error {
	if len(h) > 253 {
		return fmt.Errorf("hostname exceeds 253 bytes")
	}
	labels := strings.Split(h, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid DNS label length")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("DNS label %q must not start or end with '-'", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return fmt.Errorf("DNS label %q contains forbidden character %q", label, c)
			}
		}
	}
	//Why: Per WHATWG URL and IANA/RFC 3986 rules, a DNS hostname's final label
	// cannot be numeric (all-digits or 0x-hex); rejecting it fail-closed blocks
	// arbitrary-length numeric IPv4 disguises regardless of label count.
	last := labels[len(labels)-1]
	if isNumericLabel(last) {
		return fmt.Errorf("final DNS label %q must not be numeric", last)
	}
	return nil
}

func isNumericLabel(label string) bool {
	if label == "" {
		return false
	}
	if strings.HasPrefix(label, "0x") && len(label) > 2 {
		for i := 2; i < len(label); i++ {
			c := label[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(label); i++ {
		if label[i] < '0' || label[i] > '9' {
			return false
		}
	}
	return true
}

// IsLoopbackHost reports whether host is a valid canonical loopback IP literal
// or localhost name. Invalid/malformed hosts return false fail-closed.
func IsLoopbackHost(host string) bool {
	canonical, addr, isIP, err := parseStrictHost(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	if isIP {
		return addr.Unmap().WithZone("").IsLoopback()
	}
	return canonical == "localhost" || strings.HasSuffix(canonical, ".localhost")
}

// IsPrivateOrLocalHost reports whether host is localhost, host.docker.internal,
// or a valid canonical private/loopback IP literal. Invalid hosts return false.
func IsPrivateOrLocalHost(host string) bool {
	canonical, addr, isIP, err := parseStrictHost(strings.TrimSpace(host))
	if err != nil {
		return false
	}
	if isIP {
		return IsPrivateOrLoopbackIP(addr)
	}
	return canonical == "localhost" || strings.HasSuffix(canonical, ".localhost") || canonical == "host.docker.internal"
}
