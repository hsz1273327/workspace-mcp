package mcp

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestTasksUIKill_EnforcesCSRFHeaderOutsideBuiltinLogin_R17(t *testing.T) {
	deps := newTestDeps(t, true)
	deps.Config.Server.AllowedHosts = []string{"mcp.example.com"}
	deps.Config.Server.TasksUIEnabled = true
	deps.Config.Auth.LocalDevBypass = false
	deps.Config.Auth.Mode = "cloudflare_access"
	deps.Config.Auth.PublicOrigin = "https://mcp.example.com"
	deps.Config.Auth.CloudflareAccess.TeamDomain = "https://team.cloudflareaccess.com"
	deps.Config.Auth.CloudflareAccess.Audience = "cf-aud"
	deps.Auth = &round24CFStubMiddleware{acceptCookie: "valid-cf-jwt"}

	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}

	// 1. POST /kill without Origin/Sec-Fetch-Site must be rejected (403).
	reqNoHeader := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/tasks/api/bg-123/kill", nil)
	reqNoHeader.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "valid-cf-jwt"})
	recNoHeader := httptest.NewRecorder()
	handler.ServeHTTP(recNoHeader, reqNoHeader)
	if recNoHeader.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF headers are missing on cookie-auth kill POST, got %d: %s", recNoHeader.Code, recNoHeader.Body.String())
	}

	// 2. POST /kill WITH matching Origin + Sec-Fetch-Site passes CSRF check (and reaches task lookup -> 404).
	reqWithHeader := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/tasks/api/bg-123/kill", nil)
	reqWithHeader.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "valid-cf-jwt"})
	reqWithHeader.Header.Set("Origin", "https://mcp.example.com")
	reqWithHeader.Header.Set("Sec-Fetch-Site", "same-origin")
	recWithHeader := httptest.NewRecorder()
	handler.ServeHTTP(recWithHeader, reqWithHeader)
	if recWithHeader.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after passing CSRF check with Origin + Sec-Fetch-Site, got %d: %s", recWithHeader.Code, recWithHeader.Body.String())
	}

	// Verify provenance helper stays fail-closed when stub middleware omits Provenance.
	if !security.CSRFRequired(security.AuthModeDashboard, security.ProvenanceUnknown, false) {
		t.Fatal("expected CSRFRequired to fail-closed when provenance is absent")
	}
}
