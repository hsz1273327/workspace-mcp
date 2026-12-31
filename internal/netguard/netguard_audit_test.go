package netguard

import "testing"

func TestMatrixAndTrailingDotTraversalRejected(t *testing.T) {
	for _, bad := range []string{"..;", "..;x", ".;", ".. ", "..."} {
		if err := ValidatePathParam(bad); err == nil {
			t.Errorf("ValidatePathParam(%q) = nil, want error", bad)
		}
	}
	for _, p := range []string{"/api/v1/..;/secret", "/api/v1/..;x/secret", "/api/v1/%2e%2e;/secret", "/api/v1/..%20/secret"} {
		if err := ValidateResolvedPath("/api/v1", p); err == nil {
			t.Errorf("ValidateResolvedPath(%q) = nil, want error", p)
		}
	}
}
