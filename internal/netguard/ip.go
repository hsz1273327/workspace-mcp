package netguard

import (
	"net/netip"
	"strconv"
	"strings"
)

var (
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),         // "This" network / unspecified
		netip.MustParsePrefix("100.64.0.0/10"),     // Shared address space / CGNAT (includes Alibaba 100.100.100.200)
		netip.MustParsePrefix("168.63.129.16/32"),  // Azure WireServer / host-service endpoint
		netip.MustParsePrefix("169.254.0.0/16"),    // IPv4 link-local & AWS/GCP/Azure metadata
		netip.MustParsePrefix("192.0.0.0/24"),      // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),      // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),     // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"),   // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),    // TEST-NET-3
		netip.MustParsePrefix("224.0.0.0/4"),       // Multicast
		netip.MustParsePrefix("240.0.0.0/4"),       // Reserved / broadcast
		netip.MustParsePrefix("::/128"),            // Unspecified IPv6
		netip.MustParsePrefix("100::/64"),          // Discard-Only
		netip.MustParsePrefix("2001:db8::/32"),     // Documentation
		netip.MustParsePrefix("2001::/32"),         // Teredo IPv6 tunneling (embeds IPv4)
		netip.MustParsePrefix("fe80::/10"),         // IPv6 link-local
		netip.MustParsePrefix("fec0::/10"),         // Deprecated IPv6 site-local
		netip.MustParsePrefix("ff00::/8"),          // IPv6 multicast
		netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 IMDS
		netip.MustParsePrefix("fd20:ce::254/128"),  // GCP IPv6 metadata
		netip.MustParsePrefix("64:ff9b:1::/48"),    // RFC 8215 local-use NAT64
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

// IsLoopbackHost reports whether host is a literal loopback IP (including
// legacy numeric/octal/hex IPv4 shorthand) or localhost name.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, ok := parseHostIPOrLegacyIPv4(h); ok {
		return addr.Unmap().WithZone("").IsLoopback()
	}
	return false
}

// IsPrivateOrLocalHost reports whether host is localhost, host.docker.internal,
// or a literal private/loopback IP address (including legacy IPv4 shorthand).
func IsPrivateOrLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "host.docker.internal" {
		return true
	}
	if addr, ok := parseHostIPOrLegacyIPv4(h); ok {
		return IsPrivateOrLoopbackIP(addr)
	}
	return false
}

// parseHostIPOrLegacyIPv4 parses canonical IP literals and legacy inet_aton
// IPv4 shorthand forms (e.g. 127.1, 2130706433, 0x7f.0.0.1, 0177.0.0.1).
func parseHostIPOrLegacyIPv4(h string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr, true
	}
	return parseLegacyIPv4(h)
}

// isNonCanonicalNumericIPv4Host reports whether host is a non-canonical
// numeric/octal/hex IPv4-like literal (including invalid overflows like 0999)
// that OS resolvers or browsers may interpret as an IPv4 address.
// Why: Rejecting non-canonical numeric hosts fail-closed prevents bypasses such
// as https://2130706433/ or https://0177.0.0.1/ being treated as public DNS names.
func isNonCanonicalNumericIPv4Host(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	if _, ok := parseLegacyIPv4(h); ok {
		return true
	}
	parts := strings.Split(h, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !isNumericIPv4Part(p) {
			return false
		}
	}
	return true
}

func isNumericIPv4Part(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "0x") {
		if len(p) == 2 {
			return false
		}
		for i := 2; i < len(p); i++ {
			c := p[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	return true
}

func parseLegacyIPv4(h string) (netip.Addr, bool) {
	if h == "" {
		return netip.Addr{}, false
	}
	parts := strings.Split(h, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return netip.Addr{}, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" || p[0] == '+' || p[0] == '-' {
			return netip.Addr{}, false
		}
		base := 10
		digits := p
		switch {
		case strings.HasPrefix(p, "0x"):
			base = 16
			digits = p[2:]
		case len(p) > 1 && p[0] == '0':
			base = 8
			digits = p[1:]
		}
		if digits == "" {
			return netip.Addr{}, false
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil {
			return netip.Addr{}, false
		}
		vals[i] = v
	}
	var ip uint32
	switch len(vals) {
	case 1:
		ip = uint32(vals[0])
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1])
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
	case 4:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
			return netip.Addr{}, false
		}
		ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
	}
	return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
}
