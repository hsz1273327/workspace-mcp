package netguard

import (
	"net/netip"
	"strings"
)

var (
	blockedPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),         // "This" network / unspecified
		netip.MustParsePrefix("100.64.0.0/10"),     // Shared address space / CGNAT (includes Alibaba 100.100.100.200)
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
		netip.MustParsePrefix("fe80::/10"),         // IPv6 link-local
		netip.MustParsePrefix("ff00::/8"),          // IPv6 multicast
		netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 IMDS
	}
	privatePrefixes = []netip.Prefix{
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
	return false
}

// IsLoopbackHost reports whether host is a literal loopback IP or localhost name.
func IsLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().WithZone("").IsLoopback()
	}
	return false
}

// IsPrivateOrLocalHost reports whether host is localhost, host.docker.internal,
// or a literal private/loopback IP address.
func IsPrivateOrLocalHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "host.docker.internal" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return IsPrivateOrLoopbackIP(addr)
	}
	return false
}
