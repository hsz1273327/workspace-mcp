package security

import (
	"testing"
	"time"
)

func TestDashboardSessionCookie_RejectsExactExpiryBoundary_R26(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv := newDashboardAuthTestServer(t, &now)

	c := issueDashboardSessionForTest(t, srv, "reader-a", time.Minute)
	// Still valid 1 second before exp.
	now = now.Add(59 * time.Second)
	if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); !ok {
		t.Fatal("expected cookie to be valid before exp")
	}
	// Expired at exact exp boundary (now == exp).
	now = now.Add(1 * time.Second)
	if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); ok {
		t.Fatal("expected cookie to be rejected at exact exp boundary (now == exp)")
	}
}
