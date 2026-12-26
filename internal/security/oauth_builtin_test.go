package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

	// Base64-like secret containing '+', '/', and '=' to verify RFC 6749 §2.3.1 URL-encoded Basic Auth.
	const clientSecret = "ab+cd/ef=="

	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		ClientID:      "gemini-web",
		ClientSecret:  clientSecret,
		AdminPassword: hashedPass,
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{
			"https://oauth-redirect.googleusercontent.com/r/project-1",
			"https://gemini.google.com/oauth/callback",
			"https://oauth-redirect.googleusercontent.com/r/project-2",
		},
		ScopesSupported: []string{"mcp"},
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
		StateFile:       statePath,
		Now:             func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	if srv.EphemeralSigningSecret() {
		t.Fatal("expected non-ephemeral signing secret")
	}

	const wantCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'"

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

	// 3. GET /oauth/authorize renders HTML login page with CSRF cookie and CSP allowing whitelisted redirect origins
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
	if gotCSP := getRec.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
		t.Fatalf("unexpected GET CSP:\ngot:  %q\nwant: %q", gotCSP, wantCSP)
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

	// 3b. CSRF mismatch -> 403 Forbidden
	csrfBadForm := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"state-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {"wrong-csrf-token"},
		"password":              {"owner-strong-pass"},
		"decision":              {"approve"},
	}
	csrfBadReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(csrfBadForm.Encode()))
	csrfBadReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	csrfBadReq.AddCookie(csrfCookie)
	csrfBadRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(csrfBadRec, csrfBadReq)
	if csrfBadRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for CSRF mismatch, got %d", csrfBadRec.Code)
	}
	for _, c := range csrfBadRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrfCookie = c
		}
	}

	// 3c. Explicit deny -> 302 with error=access_denied and CSP allowing whitelisted redirect origins
	denyForm := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"state":                 {"state-123"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrfCookie.Value},
		"decision":              {"deny"},
	}
	denyReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(denyForm.Encode()))
	denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denyReq.AddCookie(csrfCookie)
	denyRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(denyRec, denyReq)
	if denyRec.Code != http.StatusFound || !strings.Contains(denyRec.Header().Get("Location"), "error=access_denied") {
		t.Fatalf("expected 302 access_denied on deny, got code=%d loc=%q", denyRec.Code, denyRec.Header().Get("Location"))
	}
	if gotCSP := denyRec.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
		t.Fatalf("unexpected deny POST CSP:\ngot:  %q\nwant: %q", gotCSP, wantCSP)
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

	// 5. POST /oauth/authorize with correct password -> 302 with code & state and CSP allowing redirect origins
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
	if gotCSP := postRec.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
		t.Fatalf("unexpected approve POST CSP:\ngot:  %q\nwant: %q", gotCSP, wantCSP)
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

	// 7. POST /oauth/token with RFC 6749 §2.3.1 URL-encoded Basic Auth credentials & PKCE -> 200 token pair
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq.SetBasicAuth(url.QueryEscape("gemini-web"), url.QueryEscape(clientSecret))
	tokRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on token exchange with URL-encoded Basic Auth, got %d (%s)", tokRec.Code, tokRec.Body.String())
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
	replayReq.SetBasicAuth("gemini-web", clientSecret)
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
	refReq.SetBasicAuth(url.QueryEscape("gemini-web"), url.QueryEscape(clientSecret))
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
	oldRefReq.SetBasicAuth("gemini-web", clientSecret)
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

	currentNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "gemini-web",
		AdminPassword:       shaSpec,
		AllowedRedirectURIs: []string{"https://gemini.google.com/oauth/callback"},
		Now:                 func() time.Time { return currentNow },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	verifier, challenge := makePKCEPair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-rate1")
	authQuery := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authQuery.Encode(), nil)
	getRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(getRec, getReq)
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrfCookie = c
		}
	}

	// Exhaust builtinRateLimitMax failed login attempts from one IP
	for i := 0; i < builtinRateLimitMax; i++ {
		form := url.Values{
			"client_id":             {"gemini-web"},
			"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
			"response_type":         {"code"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
			"csrf_token":            {csrfCookie.Value},
			"password":              {"wrong"},
			"decision":              {"approve"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(csrfCookie)
		req.RemoteAddr = "198.51.100.7:54321"
		rec := httptest.NewRecorder()
		srv.AuthorizeHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == builtinCSRFCookieName {
				csrfCookie = c
			}
		}
	}

	// Next attempt from the same IP must be rate-limited with 429 + Retry-After
	limitedForm := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://gemini.google.com/oauth/callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrfCookie.Value},
		"password":              {"secret-123"},
		"decision":              {"approve"},
	}
	limitedReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(limitedForm.Encode()))
	limitedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	limitedReq.AddCookie(csrfCookie)
	limitedReq.RemoteAddr = "198.51.100.7:54321"
	limitedRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(limitedRec, limitedReq)
	if limitedRec.Code != http.StatusTooManyRequests || limitedRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got code=%d retry=%q", limitedRec.Code, limitedRec.Header().Get("Retry-After"))
	}

	// Verify wrong PKCE code_verifier is rejected on /oauth/token
	currentNow = currentNow.Add(builtinRateLimitWindow + time.Second)
	for _, c := range limitedRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrfCookie = c
		}
	}
	limitedForm.Set("csrf_token", csrfCookie.Value)
	okAuthReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(limitedForm.Encode()))
	okAuthReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okAuthReq.AddCookie(csrfCookie)
	okAuthReq.RemoteAddr = "198.51.100.7:54321"
	okAuthRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(okAuthRec, okAuthReq)
	if okAuthRec.Code != http.StatusFound {
		t.Fatalf("expected 302 after rate-limit window elapsed, got %d", okAuthRec.Code)
	}
	loc, _ := url.Parse(okAuthRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	badPKCEForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"gemini-web"},
		"code":          {code},
		"redirect_uri":  {"https://gemini.google.com/oauth/callback"},
		"code_verifier": {verifier + "-tampered"},
	}
	badPKCEReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(badPKCEForm.Encode()))
	badPKCEReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPKCERec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(badPKCERec, badPKCEReq)
	if badPKCERec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for wrong PKCE verifier, got %d", badPKCERec.Code)
	}

	// Verify failedLogins map stays bounded under rotating IPs
	for i := 0; i < builtinMaxRateLimitIPs+50; i++ {
		srv.recordFailedLogin(fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}
	srv.mu.Lock()
	ipCount := len(srv.failedLogins)
	srv.mu.Unlock()
	if ipCount > builtinMaxRateLimitIPs {
		t.Fatalf("expected failedLogins map to be capped at %d, got %d", builtinMaxRateLimitIPs, ipCount)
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
		tok, _, _ := ParseBearerAuthorization(r)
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
		tok, _, _ := ParseBearerAuthorization(r)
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

func TestBuiltinOAuthRedirectURIPrefixAllowlistAndCSP(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		ClientID:      "multi-client",
		AdminPassword: "owner-pass",
		AllowedRedirectURIPrefixes: []string{
			"https://oauth-redirect.googleusercontent.com/r/",
			"https://chatgpt.com/connector_platform_oauth_redirect/",
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer with prefixes: %v", err)
	}

	_, challenge := makePKCEPair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-pref1")
	const wantCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'"

	// Matching Gemini & ChatGPT callback URIs succeed without restarting
	for _, okURI := range []string{
		"https://oauth-redirect.googleusercontent.com/r/random-connector-id-123",
		"https://chatgpt.com/connector_platform_oauth_redirect/session-456",
	} {
		q := url.Values{
			"client_id":             {"multi-client"},
			"redirect_uri":          {okURI},
			"response_type":         {"code"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		rec := httptest.NewRecorder()
		srv.AuthorizeHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 for allowed prefix URI %q, got %d", okURI, rec.Code)
		}
		if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
			t.Fatalf("unexpected CSP for prefix URI %q:\ngot:  %q\nwant: %q", okURI, gotCSP, wantCSP)
		}
	}

	// Traversal, sibling path, spoofed host, scheme downgrade, and fragment must all be rejected
	for _, badURI := range []string{
		"https://oauth-redirect.googleusercontent.com/r/../other",
		"https://oauth-redirect.googleusercontent.com/r/%2e%2e/other",
		"https://oauth-redirect.googleusercontent.com/other/123",
		"https://oauth-redirect.googleusercontent.com.evil.com/r/123",
		"http://oauth-redirect.googleusercontent.com/r/123",
		"https://oauth-redirect.googleusercontent.com/r/123#frag",
	} {
		q := url.Values{
			"client_id":             {"multi-client"},
			"redirect_uri":          {badURI},
			"response_type":         {"code"},
			"code_challenge":        {challenge},
			"code_challenge_method": {"S256"},
		}
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
		rec := httptest.NewRecorder()
		srv.AuthorizeHandler().ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for disallowed/traversal URI %q, got %d", badURI, rec.Code)
		}
	}
}

func TestBuiltinOAuthMultiClientIsolationAndContextTelemetry(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		MCPPath:       "/mcp",
		AdminPassword: "owner-pass",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		Clients: []BuiltinOAuthClient{
			{
				ClientID:                   "gemini-web",
				ClientSecret:               "gemini+secret/1==",
				AllowedRedirectURIPrefixes: []string{"https://oauth-redirect.googleusercontent.com/r/"},
			},
			{
				ClientID:                   "chatgpt-web",
				ClientSecret:               "chatgpt+secret/2==",
				AllowedRedirectURIPrefixes: []string{"https://chatgpt.com/connector_platform_oauth_redirect/"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer multi-client: %v", err)
	}

	verifier, challenge := makePKCEPair("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-multi")

	// Cross-client redirect_uri must be rejected (gemini-web cannot use chatgpt-web's redirect)
	crossRedir := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {"https://chatgpt.com/connector_platform_oauth_redirect/abc"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	crossRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(crossRec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+crossRedir.Encode(), nil))
	if crossRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when gemini-web uses chatgpt-web redirect URI, got %d", crossRec.Code)
	}

	// Authorize gemini-web
	gemURI := "https://oauth-redirect.googleusercontent.com/r/conn-1"
	gemQ := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {gemURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	getRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(getRec, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+gemQ.Encode(), nil))
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on gemini-web GET /oauth/authorize, got %d", getRec.Code)
	}
	if strings.Contains(getRec.Header().Get("Content-Security-Policy"), "form-action") {
		t.Fatalf("CSP must omit form-action for Chromium multi-hop redirects, got %q", getRec.Header().Get("Content-Security-Policy"))
	}
	var csrf *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrf = c
		}
	}
	postForm := url.Values{
		"client_id":             {"gemini-web"},
		"redirect_uri":          {gemURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrf.Value},
		"password":              {"owner-pass"},
		"decision":              {"approve"},
	}
	postReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(postForm.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.AddCookie(csrf)
	postRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusFound {
		t.Fatalf("expected 302 on gemini-web approve, got %d", postRec.Code)
	}
	loc, _ := url.Parse(postRec.Header().Get("Location"))
	code := loc.Query().Get("code")

	// chatgpt-web credentials cannot redeem gemini-web's authorization code
	wrongClientForm := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {gemURI},
		"code_verifier": {verifier},
	}
	wrongClientReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(wrongClientForm.Encode()))
	wrongClientReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	wrongClientReq.SetBasicAuth("chatgpt-web", "chatgpt+secret/2==")
	wrongClientRec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(wrongClientRec, wrongClientReq)
	if wrongClientRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when chatgpt-web tries to redeem gemini-web code, got %d", wrongClientRec.Code)
	}

	// Mint a fresh code for chatgpt-web and verify context client_id attribution in Middleware
	gptURI := "https://chatgpt.com/connector_platform_oauth_redirect/sess-9"
	gptQ := url.Values{
		"client_id":             {"chatgpt-web"},
		"redirect_uri":          {gptURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	getRec2 := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(getRec2, httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+gptQ.Encode(), nil))
	var csrf2 *http.Cookie
	for _, c := range getRec2.Result().Cookies() {
		if c.Name == builtinCSRFCookieName {
			csrf2 = c
		}
	}
	postForm2 := url.Values{
		"client_id":             {"chatgpt-web"},
		"redirect_uri":          {gptURI},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrf2.Value},
		"password":              {"owner-pass"},
		"decision":              {"approve"},
	}
	postReq2 := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(postForm2.Encode()))
	postReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq2.AddCookie(csrf2)
	postRec2 := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(postRec2, postReq2)
	loc2, _ := url.Parse(postRec2.Header().Get("Location"))
	code2 := loc2.Query().Get("code")

	tokForm2 := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code2},
		"redirect_uri":  {gptURI},
		"code_verifier": {verifier},
	}
	tokReq2 := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm2.Encode()))
	tokReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokReq2.SetBasicAuth(url.QueryEscape("chatgpt-web"), url.QueryEscape("chatgpt+secret/2=="))
	tokRec2 := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(tokRec2, tokReq2)
	if tokRec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on chatgpt-web token exchange, got %d (%s)", tokRec2.Code, tokRec2.Body.String())
	}
	var tokResp builtinTokenResponse
	if err := json.Unmarshal(tokRec2.Body.Bytes(), &tokResp); err != nil {
		t.Fatalf("decode token response: %v", err)
	}

	var seenClientID string
	protected := srv.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenClientID = OAuthClientIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	mcpReq.Header.Set("Authorization", "Bearer "+tokResp.AccessToken)
	mcpRec := httptest.NewRecorder()
	protected.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK || seenClientID != "chatgpt-web" {
		t.Fatalf("expected 200 and context client_id=chatgpt-web, got code=%d client_id=%q", mcpRec.Code, seenClientID)
	}
}

func TestBuiltinOAuthTrustedProxyRateLimitingPerClientIP(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		ClientID:            "gemini-web",
		AdminPassword:       "super-secret-pass",
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		TrustedProxies:      []string{"172.16.0.0/12"},
		ClientIPHeader:      "CF-Connecting-IP",
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// Attacker behind cloudflared (172.18.0.5) with CF-Connecting-IP=198.51.100.1 fails 10 times -> rate-limited.
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
		req.RemoteAddr = "172.18.0.5:44321"
		req.Header.Set("CF-Connecting-IP", "198.51.100.1")
		limited, ok := srv.VerifyDashboardLogin(req, "gemini-web", "wrong-pass")
		if limited || ok {
			t.Fatalf("attempt %d: expected (false, false), got (%v, %v)", i+1, limited, ok)
		}
	}

	// 11th attempt from the same attacker IP must be rate-limited.
	reqBlocked := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	reqBlocked.RemoteAddr = "172.18.0.5:44322"
	reqBlocked.Header.Set("CF-Connecting-IP", "198.51.100.1")
	if limited, ok := srv.VerifyDashboardLogin(reqBlocked, "gemini-web", "super-secret-pass"); !limited || ok {
		t.Fatalf("expected attacker IP to be rate-limited, got (%v, %v)", limited, ok)
	}

	// Legitimate user behind the exact same proxy IP (172.18.0.5) with a different CF-Connecting-IP succeeds.
	reqLegit := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	reqLegit.RemoteAddr = "172.18.0.5:44323"
	reqLegit.Header.Set("CF-Connecting-IP", "203.0.113.50")
	if limited, ok := srv.VerifyDashboardLogin(reqLegit, "gemini-web", "super-secret-pass"); limited || !ok {
		t.Fatalf("expected legitimate client behind same proxy to succeed, got (%v, %v)", limited, ok)
	}
}

func TestBuiltinOAuthSigningSecretMinLengthAndWeakPasswordCheck(t *testing.T) {
	_, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		ClientID:            "gemini-web",
		AdminPassword:       "strong-password-123456",
		SigningSecret:       []byte("too-short-secret"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
	})
	if err == nil || !strings.Contains(err.Error(), "at least 32 bytes") {
		t.Fatalf("expected signing_secret < 32 bytes error, got: %v", err)
	}

	for _, weak := range []string{"short", "password", "ChangeMe", "my-changeme-123456", "123456789012"} {
		if isWeak, _ := CheckWeakPassword(weak); !isWeak {
			t.Fatalf("expected CheckWeakPassword(%q) to flag as weak", weak)
		}
	}
	if isWeak, reason := CheckWeakPassword("K9#mP2!vL8$qR4xW"); isWeak {
		t.Fatalf("expected strong password not to be flagged, got reason=%q", reason)
	}
}

func TestBuiltinOAuthTokenRateLimitAndNoClientEnumeration(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		ClientID:      "real-client",
		ClientSecret:  "super-secret-value",
		AdminPassword: "admin-password-1234",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{
			"https://gemini.google.com/oauth/callback",
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	callToken := func(ip, cid, csec string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"client_id":     {cid},
			"client_secret": {csec},
			"code":          {"fake-code"},
		}
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = ip + ":12345"
		rec := httptest.NewRecorder()
		srv.TokenHandler().ServeHTTP(rec, req)
		return rec
	}

	recUnknown := callToken("198.51.100.1", "nonexistent-client", "wrong")
	recWrongSecret := callToken("198.51.100.2", "real-client", "wrong")
	if recUnknown.Code != http.StatusUnauthorized || recWrongSecret.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for both, got unknown=%d wrongSecret=%d", recUnknown.Code, recWrongSecret.Code)
	}
	if recUnknown.Body.String() != recWrongSecret.Body.String() {
		t.Fatalf("expected identical error body to prevent client_id enumeration:\nunknown=%s\nwrong=%s", recUnknown.Body.String(), recWrongSecret.Body.String())
	}

	for i := 0; i < builtinTokenRateLimitMax; i++ {
		rec := callToken("198.51.100.10", "real-client", "wrong")
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i+1, rec.Code)
		}
	}
	recLimited := callToken("198.51.100.10", "real-client", "super-secret-value")
	if recLimited.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after %d failed token requests, got %d", builtinTokenRateLimitMax, recLimited.Code)
	}
	if recLimited.Header().Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}

	recOther := callToken("198.51.100.11", "real-client", "wrong")
	if recOther.Code != http.StatusUnauthorized {
		t.Fatalf("expected distinct IP not to be rate-limited, got %d", recOther.Code)
	}
}

func TestBuiltinOAuthAuthorizeBaseParamsNoClientEnumeration(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		ClientID:            "gemini-web",
		ClientSecret:        "secret-1",
		AdminPassword:       "admin-password-1234",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://gemini.google.com/oauth/callback"},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	errUnknown := srv.validateAuthorizeBaseParams("not-a-real-client", "https://gemini.google.com/oauth/callback")
	errBadRedirect := srv.validateAuthorizeBaseParams("gemini-web", "https://evil.example.com/cb")
	if errUnknown == nil || errBadRedirect == nil {
		t.Fatalf("expected both unknown client_id and disallowed redirect_uri to fail, got %v / %v", errUnknown, errBadRedirect)
	}
	const generic = "invalid client_id or redirect_uri"
	if errUnknown.Error() != generic || errBadRedirect.Error() != generic {
		t.Fatalf("expected indistinguishable generic error %q, got %q / %q", generic, errUnknown, errBadRedirect)
	}
}

func TestBuiltinOAuthGlobalFailedLoginCircuitBreaker(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		ClientID:      "gemini-web",
		ClientSecret:  "secret-1",
		AdminPassword: "admin-password-1234",
		SigningSecret: []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{
			"https://gemini.google.com/oauth/callback",
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	for i := 0; i < builtinGlobalRateLimitMax; i++ {
		srv.recordFailedLogin(fmt.Sprintf("203.0.113.%d", i%250+1))
	}

	if !srv.isRateLimited("198.51.100.99") {
		t.Fatal("expected unseen IP to be blocked once global failed-login circuit breaker trips")
	}

	// The distributed global breaker uses a short dedicated window so an
	// unauthenticated attacker cannot trigger a 15-minute admin blackout.
	now = now.Add(builtinGlobalRateLimitWindow + time.Second)
	if srv.isRateLimited("198.51.100.99") {
		t.Fatal("expected global circuit breaker to reset after global rate-limit window elapses")
	}

	// A legitimate successful login clears any residual global failure count immediately.
	for i := 0; i < builtinGlobalRateLimitMax; i++ {
		srv.recordFailedLogin(fmt.Sprintf("192.0.2.%d", i%250+1))
	}
	if !srv.isRateLimited("198.51.100.99") {
		t.Fatal("expected global breaker to trip again")
	}
	srv.clearFailedLogins("198.51.100.99")
	if srv.isRateLimited("198.51.100.99") {
		t.Fatal("expected clearFailedLogins to reset residual global failed-login count")
	}
}

func TestBuiltinOAuthRefreshRotationFailsClosedOnPersistError(t *testing.T) {
	stateDir := t.TempDir()
	statePath := filepath.Join(stateDir, "oauth_state.json")
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:       "https://mcp.example.com",
		AdminPassword:   "S3cur3-P@ssw0rd-Long!",
		SigningSecret:   []byte("test-signing-secret-0123456789abcdef"),
		StateFile:       statePath,
		AccessTokenTTL:  time.Hour,
		RefreshTokenTTL: 24 * time.Hour,
		Clients: []BuiltinOAuthClient{
			{
				ClientID:            "test-client",
				ClientSecret:        "test-secret",
				AllowedRedirectURIs: []string{"https://client.example.com/cb"},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// Seed a valid refresh token directly into server state.
	rawRefresh := "valid-refresh-token-for-fail-closed-test"
	srv.mu.Lock()
	srv.refreshTokens[hashTokenHex(rawRefresh)] = refreshTokenRecord{
		ClientID:  "test-client",
		Scope:     "mcp",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	srv.mu.Unlock()

	// Point stateFile to an unwritable path (directory) so saveStateFileLocked fails.
	badPath := filepath.Join(stateDir, "blocking-dir")
	if err := os.MkdirAll(badPath, 0o700); err != nil {
		t.Fatal(err)
	}
	srv.mu.Lock()
	srv.stateFile = badPath
	srv.mu.Unlock()

	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rawRefresh},
		"client_id":     {"test-client"},
		"client_secret": {"test-secret"},
	}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	srv.TokenHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 server_error when state persistence fails, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "server_error") {
		t.Fatalf("expected server_error payload, got: %s", rec.Body.String())
	}
}

func TestVerifyPasswordRejectsExcessivePBKDF2Iterations(t *testing.T) {
	salt := []byte("0123456789abcdef")
	dk := pbkdf2SHA256([]byte("secret"), salt, 10000, 32)
	spec := "pbkdf2-sha256:600001$" + base64.RawURLEncoding.EncodeToString(salt) + "$" + base64.RawURLEncoding.EncodeToString(dk)
	if verifyPassword("secret", spec) {
		t.Fatal("expected PBKDF2 iteration count above 600000 to be rejected")
	}
}
