package security

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newDashboardAuthTestServer(t *testing.T, now *time.Time) *BuiltinOAuthServer {
	t.Helper()
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		AdminPassword:       "owner-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Clients: []BuiltinOAuthClient{
			{ClientID: "reader-a", ClientSecret: "sec-a"},
			{ClientID: "reader-b", ClientSecret: "sec-b"},
		},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
		Now:             func() time.Time { return *now },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	return srv
}

func issueDashboardSessionForTest(t *testing.T, srv *BuiltinOAuthServer, clientID string, ttl time.Duration) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	if err := srv.IssueDashboardSessionCookie(rec, "/tasks", clientID, ttl); err != nil {
		t.Fatalf("IssueDashboardSessionCookie: %v", err)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == dashboardSessionCookieName {
			return c
		}
	}
	t.Fatal("dashboard session cookie was not set")
	return nil
}

func dashboardRequestWithCookie(c *http.Cookie) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/tasks", nil)
	req.AddCookie(c)
	return req
}

func TestDashboardSessionCookieValidation(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	srv := newDashboardAuthTestServer(t, &now)

	t.Run("valid cookie", func(t *testing.T) {
		c := issueDashboardSessionForTest(t, srv, "reader-a", time.Hour)
		clientID, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c))
		if !ok || clientID != "reader-a" {
			t.Fatalf("expected valid cookie for reader-a, got clientID=%q ok=%v", clientID, ok)
		}
	})

	t.Run("tampered signature rejected", func(t *testing.T) {
		c := issueDashboardSessionForTest(t, srv, "reader-a", time.Hour)
		tampered := *c
		last := tampered.Value[len(tampered.Value)-1]
		if last == 'A' {
			tampered.Value = tampered.Value[:len(tampered.Value)-1] + "B"
		} else {
			tampered.Value = tampered.Value[:len(tampered.Value)-1] + "A"
		}
		if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(&tampered)); ok {
			t.Fatal("expected tampered cookie signature to be rejected")
		}
	})

	t.Run("expired cookie rejected", func(t *testing.T) {
		c := issueDashboardSessionForTest(t, srv, "reader-a", time.Minute)
		now = now.Add(2 * time.Minute)
		defer func() { now = now.Add(-2 * time.Minute) }()
		if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); ok {
			t.Fatal("expected expired dashboard session cookie to be rejected")
		}
	})

	t.Run("removed client rejected", func(t *testing.T) {
		c := issueDashboardSessionForTest(t, srv, "reader-b", time.Hour)
		saved := srv.clients
		srv.clients = saved[:1]
		defer func() { srv.clients = saved }()
		if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); ok {
			t.Fatal("expected cookie bound to removed client to be rejected")
		}
	})

	t.Run("server-side revocation after logout", func(t *testing.T) {
		c := issueDashboardSessionForTest(t, srv, "reader-a", time.Hour)
		if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); !ok {
			t.Fatal("expected freshly issued cookie to verify before revocation")
		}
		srv.RevokeDashboardSessionCookie(dashboardRequestWithCookie(c))
		if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); ok {
			t.Fatal("expected revoked cookie to be rejected after logout")
		}

		// Revocation is per-session (jti): a newly issued cookie for the same client still works.
		fresh := issueDashboardSessionForTest(t, srv, "reader-a", time.Hour)
		if cid, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(fresh)); !ok || cid != "reader-a" {
			t.Fatalf("expected a new session to remain valid after revoking an old one, got clientID=%q ok=%v", cid, ok)
		}
	})

	t.Run("tampered cookie cannot be revoked", func(t *testing.T) {
		c := issueDashboardSessionForTest(t, srv, "reader-a", time.Hour)
		tampered := *c
		tampered.Value = "forged." + c.Value
		srv.RevokeDashboardSessionCookie(dashboardRequestWithCookie(&tampered))
		if _, ok := srv.VerifyDashboardSessionCookie(dashboardRequestWithCookie(c)); !ok {
			t.Fatal("expected forged cookie revocation attempt to be ignored")
		}
	})
}
