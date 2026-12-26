package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHostAllowlist_RejectsLoopbackWhenExplicitAllowedHostsConfiguredExceptHealthz(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. Non-health route with Host: localhost must be rejected when AllowedHosts is explicitly configured.
	reqMCP := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqMCP.Host = "localhost:8080"
	recMCP := httptest.NewRecorder()
	handler.ServeHTTP(recMCP, reqMCP)
	if recMCP.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for /mcp with Host=localhost:8080 under explicit AllowedHosts, got %d", recMCP.Code)
	}

	// 2. Local loopback GET /healthz remains allowed for container/systemd health probes.
	reqHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqHealth.Host = "127.0.0.1:8080"
	recHealth := httptest.NewRecorder()
	handler.ServeHTTP(recHealth, reqHealth)
	if recHealth.Code != http.StatusOK {
		t.Fatalf("expected 200 for GET /healthz with Host=127.0.0.1:8080, got %d", recHealth.Code)
	}

	// 3. Non-loopback unlisted Host on /healthz is still rejected.
	reqEvilHealth := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqEvilHealth.Host = "evil.example.com"
	recEvilHealth := httptest.NewRecorder()
	handler.ServeHTTP(recEvilHealth, reqEvilHealth)
	if recEvilHealth.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for GET /healthz with Host=evil.example.com, got %d", recEvilHealth.Code)
	}
}
