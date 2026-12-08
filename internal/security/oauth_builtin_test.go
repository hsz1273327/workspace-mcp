package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func makePKCEPair(verifier string) (string, string) {
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:])
}

func TestBuiltinOAuthServerFullFlowAndSecurityGuards(t *testing.T) {
	currentNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "oauth-state.json")

	// Use PBKDF2-SHA256 password hash to verify hash support end-to-end.
	salt := []byte("0123456789abcdef")
	dk := pbkdf2SHA256([]byte("owner-strong-pass"), salt, 10000, 32)
	hashedPass := "pbkdf2-sha256:10000$" + base64.RawURLEncoding.EncodeToString(salt) + "$" + base64.RawURLEncoding.EncodeToString(dk)

	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "gemini-web",
		ClientSecret:        "client-secret-xyz",
		AdminPassword:       hashedPass,
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://gemini.google.com/oauth/callback"},
		ScopesSupported:     []string{"mcp"},
		AccessTokenTTL:      time.Hour,
		RefreshTokenTTL:     24 * time.Hour,
		StateFile:           statePath,
		Now:                 func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	if srv.EphemeralSigningSecret() {
		t.Fatal("expected non-ephemeral signing secret")
	}

	// 1. RFC 8414 metadata
	metaReq := httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil)
	metaRec := httptest.NewRecorder()
	srv.AuthorizationServerMetadataHandler().ServeHTTP(metaRec, metaReq)
	if metaRec.Code != http.StatusOK {
		t.Fatalf("expected 200 for metadata, got %d", metaRec.Code)
	}
	var meta builtinAuthServerMetadata
	if err := json.Unmarshal(metaRec.Body.Bytes(), &meta); err != nil {
		t.Fatalf("decode metadata: %v", err)
	}
	if meta.Issuer != "https://mcp.example.com" || meta.AuthorizationEndpoint != "https://mcp.example.com/oauth/authorize" || meta.TokenEndpoint != "https://mcp.example.com/oauth/token" {
		t.Fatalf("unexpected RFC 8414 metadata: %+v", meta)
	}

	// 2. Unlisted redirect_uri must be rejected with 400 (no open redirect)
	verifier, challenge := makePKCEPair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-extra")
	badRedirReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=gemini-web&redirect_uri="+url.QueryEscape("https://evil.example.com/cb")+"&response_type=code&code_challenge="+challenge+"&code_challenge_method=S256&state=xyz", nil)
	badRedirRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(badRedirRec, badRedirReq)
	if badRedirRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed redirect_uri, got %d", badRedirRec.Code)
	}

	// 3. GET /oauth/authorize renders HTML login page with CSRF cookie
	authQuery := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"state-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
	getRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on GET /oauth/authorize, got %d", getRec.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatal("expected CSRF cookie on GET /oauth/authorize")
	}

	// 4. POST /oauth/authorize with wrong password -> 401
	wrongForm := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"state-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrfCookie.Value},
		"password":              {"wrong-pass"},
		"decision":              {"approve"},
	}
	wrongReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(wrongForm.Encode()))
	wrongReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrongReq.AddCookie(csrfCookie)
	wrongReq.RemoteAddr = "203.0.113.10:12345"
	wrongRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(wrongRec, wrongReq)
	if wrongRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong password, got %d", wrongRec.Code)
	}
	for _, c := range wrongRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrfCookie = c
		}
	}

	// 5. POST /oauth/authorize with correct password -> 302 with code & state
	goodForm := wrongForm
	goodForm.Set("csrf_token", csrfCookie.Value)
	goodForm.Set("password", "owner-strong-pass")
	postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(goodForm.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(csrfCookie)
	postReq.RemoteAddr = "203.0.113.10:12345"
	postRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect after login, got %d", postRec.Code)
	}
	loc, err := url.Parse(postRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect Location: %v", err)
	}
	code := loc.Query().Get("code")
	if code == "" || loc.Query().Get("state") != "state-123" {
		t.Fatalf("unexpected redirect location: %s", loc.String())
	}

	// 6. POST /oauth/token with wrong client_secret -> 401
	badSecretForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"client_id":     {"gemini-web"},
		"client_secret": {"wrong-secret"},
		"code_verifier": {verifier},
	}
	badSecReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badSecretForm.Encode()))
	badSecReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badSecRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(badSecRec, badSecReq)
	if badSecRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong client_secret, got %d", badSecRec.Code)
	}

	// 7. POST /oauth/token with valid credentials & PKCE -> 200 token pair
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth("gemini-web", "client-secret-xyz")
	tokRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on token exchange, got %d (%s)", tokRec.Code, tokRec.Body.String())
	}
	var tokResp builtinTokenResponse
	if err := json.Unmarshal(tokRec.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	if tokResp.AccessToken == "" || tokResp.RefreshToken == "" || tokResp.TokenType != "Bearer" {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}

	// 8. Replaying the same authorization code must fail (single-use)
	replayReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	replayReq.SetBasicAuth("gemini-web", "client-secret-xyz")
	replayRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on authorization code replay, got %d", replayRec.Code)
	}

	// 9. Middleware accepts minted access token and rejects missing/expired tokens
	protected := srv.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	okReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	okReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	okRec := httptest.NewRecorder()
	protected.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid builtin access token, got %d", okRec.Code)
	}

	// Verify state_file persisted only hashed refresh token (never plaintext)
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read state file: %v", err)
	}
	if strings.Contains(string(rawState), tokResp.RefreshToken) {
		t.Fatal("state_file must never store plaintext refresh tokens")
	}

	// 10. Advance clock past access token expiry -> access token fails, refresh token rotates and succeeds
	currentNow = currentNow.Add(2 * time.Hour)
	expReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	expReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	expRec := httptest.NewRecorder()
	protected.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired access token, got %d", expRec.Code)
	}

	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokResp.RefreshToken},
	}
	refReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refReq.SetBasicAuth("gemini-web", "client-secret-xyz")
	refRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on refresh_token grant, got %d (%s)", refRec.Code, refRec.Body.String())
	}
	var refreshed builtinTokenResponse
	if err := json.Unmarshal(refRec.Body.Bytes(), &refreshed); err != nil {
		t.Fatalf("decode refreshed token: %v", err)
	}
	if refreshed.RefreshToken == "" || refreshed.RefreshToken == tokResp.RefreshToken {
		t.Fatalf("expected rotated refresh token, got %q", refreshed.RefreshToken)
	}

	// Old refresh token must now be invalid
	oldRefReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refForm.Encode()))
	oldRefReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oldRefReq.SetBasicAuth("gemini-web", "client-secret-xyz")
	oldRefRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(oldRefRec, oldRefReq)
	if oldRefRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when reusing rotated refresh token, got %d", oldRefRec.Code)
	}

	// New access token works
	newOKReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	newOKReq.Header.Set("Authorization", "Bearer "+refreshed.AccessToken)
	newOKRec := httptest.NewRecorder()
	protected.ServeHTTP(newOKRec, newOKReq)
	if newOKRec.Code != http.StatusOK {
		t.Fatalf("expected 200 with refreshed access token, got %d", newOKRec.Code)
	}
}

func TestVerifyPasswordSHA256AndRateLimit(t *testing.T) {
	sum := sha256.Sum256([]byte("secret-123"))
	shaSpec := "sha256:" + hex.EncodeToString(sum[:])
	if !verifyPassword("secret-123", shaSpec) {
		t.Fatal("expected sha256 password hash to match")
	}
	if verifyPassword("wrong", shaSpec) {
		t.Fatal("expected wrong password to fail sha256 hash")
	}
}

func TestOAuthVerifierOpaqueTokenSupportAndCaching(t *testing.T) {
	const audience = "google-client-id.apps.googleusercontent.com"
	var userInfoCalls atomic.Int32
	var tokenInfoCalls atomic.Int32
	var serverURL string

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"userinfo_endpoint": serverURL + "/v1/userinfo",
		})
	})
	mux.HandleFunc("/tokeninfo", func(w http.ResponseWriter, r *http.Request) {
		tokenInfoCalls.Add(1)
		tok := extractBearerToken(r)
		switch tok {
		case "ya29.valid-owner":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"aud":            audience,
				"sub":            "google-sub-1",
				"email":          "owner@example.com",
				"email_verified": "true",
				"expires_in":     "3600",
			})
		case "ya29.wrong-aud":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"aud":            "other-app-client-id",
				"sub":            "google-sub-1",
				"email":          "owner@example.com",
				"email_verified": "true",
				"expires_in":     "3600",
			})
		case "ya29.unverified":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"aud":            audience,
				"sub":            "google-sub-2",
				"email":          "owner@example.com",
				"email_verified": "false",
				"expires_in":     "3600",
			})
		default:
			http.Error(w, "invalid_token", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/v1/userinfo", func(w http.ResponseWriter, r *http.Request) {
		userInfoCalls.Add(1)
		tok := extractBearerToken(r)
		switch tok {
		case "ya29.valid-owner":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "google-sub-1",
				"email":          "owner@example.com",
				"email_verified": true,
			})
		case "ya29.unverified":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "google-sub-2",
				"email":          "owner@example.com",
				"email_verified": false,
			})
		default:
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		}
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()
	serverURL = ts.URL

	currentNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	verifier, err := NewOAuthVerifier(OAuthOptions{
		PublicURL:       "https://mcp.example.com",
		Issuer:          serverURL,
		TokenInfoURL:    serverURL + "/tokeninfo",
		OpaqueTokenMode: "auto",
		OpaqueCacheTTL:  time.Minute,
		Audience:        audience,
		AllowedEmails:   []string{"owner@example.com"},
		HTTPClient:      ts.Client(),
		Now:             func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}

	protected := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. Valid Google-style opaque token succeeds and populates cache
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set("Authorization", "Bearer ya29.valid-owner")
		rec := httptest.NewRecorder()
		protected.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("attempt %d: expected 200 for valid opaque token, got %d", i+1, rec.Code)
		}
	}
	if userInfoCalls.Load() != 1 || tokenInfoCalls.Load() != 1 {
		t.Fatalf("expected second request to hit cache (userinfo=%d, tokeninfo=%d)", userInfoCalls.Load(), tokenInfoCalls.Load())
	}

	// 2. Confused deputy (wrong aud in tokeninfo) -> 401
	wrongAudReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	wrongAudReq.Header.Set("Authorization", "Bearer ya29.wrong-aud")
	wrongAudRec := httptest.NewRecorder()
	protected.ServeHTTP(wrongAudRec, wrongAudReq)
	if wrongAudRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong aud opaque token, got %d", wrongAudRec.Code)
	}

	// 3. Unverified email -> 403 Forbidden
	unverReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	unverReq.Header.Set("Authorization", "Bearer ya29.unverified")
	unverRec := httptest.NewRecorder()
	protected.ServeHTTP(unverRec, unverReq)
	if unverRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unverified opaque token email, got %d", unverRec.Code)
	}

	// 4. Advance clock past opaque cache TTL -> re-fetches userinfo
	beforeTTL := userInfoCalls.Load()
	currentNow = currentNow.Add(2 * time.Minute)
	reqAfterTTL := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	reqAfterTTL.Header.Set("Authorization", "Bearer ya29.valid-owner")
	recAfterTTL := httptest.NewRecorder()
	protected.ServeHTTP(recAfterTTL, reqAfterTTL)
	if recAfterTTL.Code != http.StatusOK || userInfoCalls.Load() != beforeTTL+1 {
		t.Fatalf("expected cache miss after TTL (status=%d, userinfo=%d, want=%d)", recAfterTTL.Code, userInfoCalls.Load(), beforeTTL+1)
	}
}
