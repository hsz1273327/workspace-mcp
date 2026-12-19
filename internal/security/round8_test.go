package security

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBuiltinOAuth_CrossClientRefreshDoesNotRevokeVictimToken(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		AdminPassword: "owner-pass",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Clients: []BuiltinOAuthClient{
			{ClientID: "client-a", ClientSecret: "secret-a-0123456789abcdef", AllowedRedirectURIs: []string{"https://client-a.example.com/cb"}},
			{ClientID: "client-b", ClientSecret: "secret-b-0123456789abcdef", AllowedRedirectURIs: []string{"https://client-b.example.com/cb"}},
		},
		AccessTokenTTL:  10 * time.Minute,
		RefreshTokenTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	rawRefresh := "victim-refresh-token-12345"
	srv.mu.Lock()
	srv.refreshTokens[hashTokenHex(rawRefresh)] = refreshTokenRecord{
		ClientID:  "client-a",
		Scope:     "mcp:tools",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	srv.mu.Unlock()

	// Client B tries to redeem Client A's refresh token -> must fail WITHOUT deleting it.
	formB := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rawRefresh},
	}
	reqB := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(formB.Encode()))
	reqB.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqB.SetBasicAuth("client-b", "secret-b-0123456789abcdef")
	recB := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(recB, reqB)
	if recB.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_grant for cross-client refresh, got %d: %s", recB.Code, recB.Body.String())
	}

	// Client A must still be able to redeem its valid refresh token.
	formA := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rawRefresh},
	}
	reqA := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(formA.Encode()))
	reqA.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqA.SetBasicAuth("client-a", "secret-a-0123456789abcdef")
	recA := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(recA, reqA)
	if recA.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for legitimate owner refresh after cross-client attempt, got %d: %s", recA.Code, recA.Body.String())
	}
}
