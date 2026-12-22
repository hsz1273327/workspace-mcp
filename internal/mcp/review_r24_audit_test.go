package mcp

import "testing"

func TestIsHostAllowed_DefaultPortConfigMatchesPortlessHost_R24(t *testing.T) {
	allowedHTTPS := map[string]struct{}{
		"mcp.example.com:443": {},
		"[2001:db8::1]:443":   {},
	}
	if !isHostAllowed("mcp.example.com", allowedHTTPS) {
		t.Fatal("expected bare host mcp.example.com to match mcp.example.com:443")
	}
	if !isHostAllowed("mcp.example.com:443", allowedHTTPS) {
		t.Fatal("expected exact host:443 to match mcp.example.com:443")
	}
	if !isHostAllowed("[2001:db8::1]", allowedHTTPS) {
		t.Fatal("expected bracketed IPv6 host without port to match [2001:db8::1]:443")
	}
	if isHostAllowed("mcp.example.com:8080", allowedHTTPS) {
		t.Fatal("expected non-default port 8080 to be rejected when only :443 is allowed")
	}
	if isHostAllowed("mcp.example.com:80", allowedHTTPS) {
		t.Fatal("expected explicit :80 to be rejected when only :443 is allowed")
	}

	allowedHTTP := map[string]struct{}{
		"mcp.example.com:80": {},
	}
	if !isHostAllowed("mcp.example.com", allowedHTTP) {
		t.Fatal("expected bare host mcp.example.com to match mcp.example.com:80")
	}

	allowedCustomPort := map[string]struct{}{
		"mcp.example.com:8443": {},
	}
	if isHostAllowed("mcp.example.com", allowedCustomPort) {
		t.Fatal("expected portless host to be rejected when only non-default :8443 is allowed")
	}
	if !isHostAllowed("mcp.example.com:8443", allowedCustomPort) {
		t.Fatal("expected exact non-default port :8443 to be allowed")
	}

	allowedBare := map[string]struct{}{
		"mcp.example.com": {},
	}
	if !isHostAllowed("mcp.example.com:8443", allowedBare) {
		t.Fatal("expected bare allowlist entry to continue matching any port")
	}
}
