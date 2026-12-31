package netguard

import "testing"

func TestValidatePathParamAndResolvedPathRejectMatrixAndDotSpaceTraversal(t *testing.T) {
	badParams := []string{
		"..;jsessionid=1",
		".;foo=bar",
		"abc;def",
		".. ",
		"...",
		".. .",
		".. ..",
	}
	for _, p := range badParams {
		if err := ValidatePathParam(p); err == nil {
			t.Errorf("ValidatePathParam(%q) = nil, want error", p)
		}
	}

	badPaths := []string{
		"/api/v1/..;jsessionid=1/secret",
		"/api/v1/.. ./secret",
		"/api/v1/%2e%2e%20./secret",
		"/api/v1/..%20../secret",
		"/api/v1/.../secret",
	}
	for _, p := range badPaths {
		if err := ValidateResolvedPath("/api/v1", p); err == nil {
			t.Errorf("ValidateResolvedPath(/api/v1, %q) = nil, want error", p)
		}
	}

	if err := ValidateResolvedPath("/api/v1", "/api/v1/repos/workspace-mcp"); err != nil {
		t.Errorf("expected normal path to pass, got %v", err)
	}
}
