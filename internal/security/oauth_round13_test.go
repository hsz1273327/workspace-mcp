package security

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestBuiltinOAuthAuthorizeRejectsNonApproveDecision(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		AdminPassword: "owner-password",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Clients: []BuiltinOAuthClient{
			{
				ClientID:            "test-client",
				ClientSecret:        "test-secret",
				AllowedRedirectURIs: []string{"https://client.example.com/callback"},
			},
		},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	for _, decision := range []string{"", "maybe", "yes", "invalid"} {
		t.Run("decision="+decision, func(t *testing.T) {
			q := url.Values{
				"client_id":             {"test-client"},
				"redirect_uri":          {"https://client.example.com/callback"},
				"response_type":         {"code"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
				"state":                 {"st-r13"},
			}
			getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
			getRec := httptest.NewRecorder()
			srv.AuthorizeHandler().ServeHTTP(getRec, getReq)
			if getRec.Code != http.StatusOK {
				t.Fatalf("GET /oauth/authorize failed: %d", getRec.Code)
			}
			var csrfCookie *http.Cookie
			for _, c := range getRec.Result().Cookies() {
				if c.Name == builtinCSRFCookieName {
					csrfCookie = c
					break
				}
			}
			if csrfCookie == nil {
				t.Fatal("missing CSRF cookie")
			}

			form := url.Values{
				"client_id":             {"test-client"},
				"redirect_uri":          {"https://client.example.com/callback"},
				"response_type":         {"code"},
				"code_challenge":        {challenge},
				"code_challenge_method": {"S256"},
				"state":                 {"st-r13"},
				"csrf_token":            {csrfCookie.Value},
				"password":              {"owner-password"},
			}
			if decision != "" {
				form.Set("decision", decision)
			}
			postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
			postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			postReq.AddCookie(csrfCookie)
			postRec := httptest.NewRecorder()
			srv.AuthorizeHandler().ServeHTTP(postRec, postReq)
			if postRec.Code != http.StatusFound {
				t.Fatalf("expected 302 redirect, got %d body=%s", postRec.Code, postRec.Body.String())
			}
			loc, err := url.Parse(postRec.Header().Get("Location"))
			if err != nil {
				t.Fatalf("parse redirect: %v", err)
			}
			if loc.Query().Get("code") != "" {
				t.Fatalf("expected no authorization code for decision=%q, got redirect=%q", decision, loc.String())
			}
			if loc.Query().Get("error") != "invalid_request" {
				t.Fatalf("expected invalid_request error for decision=%q, got redirect=%q", decision, loc.String())
			}
		})
	}
}
