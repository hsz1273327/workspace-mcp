package security

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDashboardSessionLogoutPersistsAcrossRestart_R21(t *testing.T) {
	now := time.Date(2026, 12, 22, 1, 0, 0, 0, time.UTC)
	stateFile := filepath.Join(t.TempDir(), "oauth-state.json")
	secret := []byte("persistent-dashboard-signing-key-32b")

	newSrv := func() *BuiltinOAuthServer {
		srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
			PublicURL:           "https://mcp.example.com",
			MCPPath:             "/mcp",
			AdminPassword:       "owner-pass",
			SigningSecret:       secret,
			StateFile:           stateFile,
			AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			Clients: []BuiltinOAuthClient{
				{ClientID: "reader-a", ClientSecret: "sec-a"},
			},
			AccessTokenTTL:  time.Hour,
			RefreshTokenTTL: 24 * time.Hour,
			Now:             func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("NewBuiltinOAuthServer: %v", err)
		}
		return srv
	}

	srv1 := newSrv()
	cookie := issueDashboardSessionForTest(t, srv1, "reader-a", time.Hour)
	if clientID, ok := srv1.VerifyDashboardSessionCookie(dashboardRequestWithCookie(cookie)); !ok || clientID != "reader-a" {
		t.Fatalf("expected cookie to be valid before logout, got clientID=%q ok=%v", clientID, ok)
	}

	srv1.RevokeDashboardSessionCookie(dashboardRequestWithCookie(cookie))
	if _, ok := srv1.VerifyDashboardSessionCookie(dashboardRequestWithCookie(cookie)); ok {
		t.Fatal("expected cookie to be rejected immediately after logout")
	}

	// Simulate server restart with the same persistent signing secret and state_file.
	srv2 := newSrv()
	if _, ok := srv2.VerifyDashboardSessionCookie(dashboardRequestWithCookie(cookie)); ok {
		t.Fatal("expected revoked dashboard session cookie to remain rejected after server restart")
	}
}

