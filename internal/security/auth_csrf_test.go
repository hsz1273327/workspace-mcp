package security

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCSRFRequiredExhaustiveMatrix(t *testing.T) {
	modes := []AuthMode{
		AuthModeUnknown,
		AuthModeNone,
		AuthModeGlobal,
		AuthModeDashboard,
		AuthModeReviewToken,
		AuthMode(99),
	}
	provs := []Provenance{
		ProvenanceUnknown,
		ProvenanceNone,
		ProvenanceBearer,
		ProvenanceEdgeServiceToken,
		ProvenanceBrowserSession,
		ProvenanceLocalDevBypass,
		Provenance(99),
	}

	for _, mode := range modes {
		for _, prov := range provs {
			for _, present := range []bool{false, true} {
				want := true
				if present && mode.Valid() {
					switch prov {
					case ProvenanceBearer, ProvenanceEdgeServiceToken, ProvenanceLocalDevBypass:
						want = false
					}
				}
				if got := CSRFRequired(mode, prov, present); got != want {
					t.Errorf("CSRFRequired(mode=%v, prov=%v, present=%v) = %v, want %v",
						mode, prov, present, got, want)
				}
			}
		}
	}
}

func TestEvaluateCSRFHeaderTruthTable(t *testing.T) {
	expected := []string{"https://mcp.example.com"}
	cases := []struct {
		name       string
		in         CSRFInput
		wantAllow  bool
		wantStatus int
	}{
		{
			name: "TRACE always 405 even for Bearer",
			in: CSRFInput{
				Method:            http.MethodTrace,
				AuthMode:          AuthModeGlobal,
				Provenance:        ProvenanceBearer,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name: "GET safe method allowed without headers",
			in: CSRFInput{
				Method:            http.MethodGet,
				AuthMode:          AuthModeDashboard,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow: true,
		},
		{
			name: "HEAD safe method allowed",
			in: CSRFInput{
				Method:            http.MethodHead,
				AuthMode:          AuthModeDashboard,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow: true,
		},
		{
			name: "OPTIONS safe method allowed",
			in: CSRFInput{
				Method:            http.MethodOptions,
				AuthMode:          AuthModeGlobal,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow: true,
		},
		{
			name: "Bearer exempt from CSRF even with cross-origin headers",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeGlobal,
				Provenance:          ProvenanceBearer,
				ProvenancePresent:   true,
				OriginHeaders:       []string{"https://evil.example.com"},
				SecFetchSiteHeaders: []string{"cross-site"},
				ExpectedOrigins:     expected,
			},
			wantAllow: true,
		},
		{
			name: "EdgeServiceToken exempt from CSRF without headers",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeGlobal,
				Provenance:        ProvenanceEdgeServiceToken,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow: true,
		},
		{
			name: "LocalDevBypass exempt when both Origin and Sec-Fetch-Site absent",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeGlobal,
				Provenance:        ProvenanceLocalDevBypass,
				ProvenancePresent: true,
				ExpectedOrigins:   []string{"http://localhost:8080", "http://127.0.0.1:8080", "http://[::1]:8080"},
			},
			wantAllow: true,
		},
		{
			name: "LocalDevBypass rejects cross-origin browser request",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeGlobal,
				Provenance:          ProvenanceLocalDevBypass,
				ProvenancePresent:   true,
				OriginHeaders:       []string{"https://evil.example.com"},
				SecFetchSiteHeaders: []string{"cross-site"},
				ExpectedOrigins:     []string{"http://localhost:8080"},
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "LocalDevBypass allows matching loopback Origin",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeGlobal,
				Provenance:        ProvenanceLocalDevBypass,
				ProvenancePresent: true,
				OriginHeaders:     []string{"http://localhost:8080"},
				ExpectedOrigins:   []string{"http://localhost:8080"},
			},
			wantAllow: true,
		},
		{
			name: "BrowserSession missing both headers rejected 403",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeDashboard,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "BrowserSession single matching Origin allowed",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeDashboard,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				OriginHeaders:     []string{"https://mcp.example.com"},
				ExpectedOrigins:   expected,
			},
			wantAllow: true,
		},
		{
			name: "BrowserSession single mismatched Origin rejected 403",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeDashboard,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				OriginHeaders:     []string{"https://evil.example.com"},
				ExpectedOrigins:   expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "BrowserSession single same-origin Sec-Fetch-Site allowed",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeDashboard,
				Provenance:          ProvenanceBrowserSession,
				ProvenancePresent:   true,
				SecFetchSiteHeaders: []string{"same-origin"},
				ExpectedOrigins:     expected,
			},
			wantAllow: true,
		},
		{
			name: "BrowserSession single same-site Sec-Fetch-Site rejected 403",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeDashboard,
				Provenance:          ProvenanceBrowserSession,
				ProvenancePresent:   true,
				SecFetchSiteHeaders: []string{"same-site"},
				ExpectedOrigins:     expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "BrowserSession both headers present and both match allowed",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeDashboard,
				Provenance:          ProvenanceBrowserSession,
				ProvenancePresent:   true,
				OriginHeaders:       []string{"https://mcp.example.com"},
				SecFetchSiteHeaders: []string{"same-origin"},
				ExpectedOrigins:     expected,
			},
			wantAllow: true,
		},
		{
			name: "BrowserSession both headers present but Origin mismatches rejected 403",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeDashboard,
				Provenance:          ProvenanceBrowserSession,
				ProvenancePresent:   true,
				OriginHeaders:       []string{"https://evil.example.com"},
				SecFetchSiteHeaders: []string{"same-origin"},
				ExpectedOrigins:     expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "BrowserSession both headers present but Sec-Fetch-Site mismatches rejected 403",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeDashboard,
				Provenance:          ProvenanceBrowserSession,
				ProvenancePresent:   true,
				OriginHeaders:       []string{"https://mcp.example.com"},
				SecFetchSiteHeaders: []string{"cross-site"},
				ExpectedOrigins:     expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "Duplicate Origin header rejected 403",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeDashboard,
				Provenance:        ProvenanceBrowserSession,
				ProvenancePresent: true,
				OriginHeaders:     []string{"https://mcp.example.com", "https://mcp.example.com"},
				ExpectedOrigins:   expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "Duplicate Sec-Fetch-Site header rejected 403",
			in: CSRFInput{
				Method:              http.MethodPost,
				AuthMode:            AuthModeDashboard,
				Provenance:          ProvenanceBrowserSession,
				ProvenancePresent:   true,
				SecFetchSiteHeaders: []string{"same-origin", "same-origin"},
				ExpectedOrigins:     expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "Missing provenance fails closed even if AuthMode valid",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeGlobal,
				Provenance:        ProvenanceBearer,
				ProvenancePresent: false,
				ExpectedOrigins:   expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
		{
			name: "ProvenanceNone on POST login requires CSRF headers",
			in: CSRFInput{
				Method:            http.MethodPost,
				AuthMode:          AuthModeNone,
				Provenance:        ProvenanceNone,
				ProvenancePresent: true,
				ExpectedOrigins:   expected,
			},
			wantAllow:  false,
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateCSRF(tc.in)
			if got.Allowed != tc.wantAllow {
				t.Fatalf("EvaluateCSRF allowed=%v (status=%d reason=%q), want %v",
					got.Allowed, got.StatusCode, got.Reason, tc.wantAllow)
			}
			if !tc.wantAllow && got.StatusCode != tc.wantStatus {
				t.Fatalf("EvaluateCSRF status=%d, want %d (reason=%q)", got.StatusCode, tc.wantStatus, got.Reason)
			}
		})
	}
}

func TestParseBearerAuthorization(t *testing.T) {
	cases := []struct {
		name        string
		headers     []string
		wantTok     string
		wantPresent bool
		wantValid   bool
	}{
		{name: "absent", headers: nil, wantTok: "", wantPresent: false, wantValid: false},
		{name: "valid bearer", headers: []string{"Bearer abc.def"}, wantTok: "abc.def", wantPresent: true, wantValid: true},
		{name: "case insensitive", headers: []string{"  bEaReR   tok123  "}, wantTok: "tok123", wantPresent: true, wantValid: true},
		{name: "duplicate headers", headers: []string{"Bearer a", "Bearer b"}, wantTok: "", wantPresent: true, wantValid: false},
		{name: "non-bearer scheme", headers: []string{"Basic dXNlcjpwYXNz"}, wantTok: "", wantPresent: true, wantValid: false},
		{name: "empty token", headers: []string{"Bearer   "}, wantTok: "", wantPresent: true, wantValid: false},
		{name: "token with space", headers: []string{"Bearer tok extra"}, wantTok: "", wantPresent: true, wantValid: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
			for _, h := range tc.headers {
				req.Header.Add("Authorization", h)
			}
			tok, present, valid := ParseBearerAuthorization(req)
			if tok != tc.wantTok || present != tc.wantPresent || valid != tc.wantValid {
				t.Fatalf("ParseBearerAuthorization = (%q, %v, %v), want (%q, %v, %v)",
					tok, present, valid, tc.wantTok, tc.wantPresent, tc.wantValid)
			}
		})
	}
}

func TestLoopbackExpectedOrigins(t *testing.T) {
	gotDefault := LoopbackExpectedOrigins("127.0.0.1:8080")
	if len(gotDefault) != 3 || gotDefault[0] != "http://localhost:8080" || gotDefault[1] != "http://127.0.0.1:8080" || gotDefault[2] != "http://[::1]:8080" {
		t.Fatalf("unexpected default loopback origins: %v", gotDefault)
	}
	got80 := LoopbackExpectedOrigins(":80")
	if len(got80) != 3 || got80[0] != "http://localhost" || got80[1] != "http://127.0.0.1" || got80[2] != "http://[::1]" {
		t.Fatalf("unexpected port-80 loopback origins: %v", got80)
	}
}

func setupTestCFJWKS(t *testing.T) (*rsa.PrivateKey, string, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	kid := "cf-test-kid-1"
	nB64 := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
	eB64 := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
	jwksBody, _ := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{"kty": "RSA", "kid": kid, "n": nB64, "e": eB64, "alg": "RS256", "use": "sig"},
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	t.Cleanup(srv.Close)
	return priv, kid, srv.URL
}

func signTestCFJWT(t *testing.T, priv *rsa.PrivateKey, kid, teamDomain, aud, commonName string) string {
	t.Helper()
	claims := map[string]any{
		"iss": teamDomain,
		"aud": []string{aud},
		"exp": time.Now().Add(10 * time.Minute).Unix(),
		"iat": time.Now().Add(-1 * time.Minute).Unix(),
		"sub": "cf-user-1",
	}
	if commonName != "" {
		claims["common_name"] = commonName
	}
	headerJSON, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payloadJSON, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(headerJSON) + "." + base64.RawURLEncoding.EncodeToString(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("rsa.SignPKCS1v15: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestCFJWTVerifierProvenanceCookieVsServiceToken(t *testing.T) {
	priv, kid, teamURL := setupTestCFJWKS(t)
	aud := "cf-aud-test"
	svcCN := "svc-token-id-123.access"

	// Fail-fast: AllowServiceTokenCSRFBypass without allowlist must fail.
	if _, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain:                  teamURL,
		Audience:                    aud,
		AllowServiceTokenCSRFBypass: true,
	}); err == nil {
		t.Fatalf("expected NewCFJWTVerifier to reject AllowServiceTokenCSRFBypass=true with empty allowlist")
	}

	vBypass, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain:                  teamURL,
		Audience:                    aud,
		AllowServiceTokenCSRFBypass: true,
		AllowedServiceTokenIDs:      []string{svcCN},
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier(bypass): %v", err)
	}
	vStrict, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain:                  teamURL,
		Audience:                    aud,
		AllowServiceTokenCSRFBypass: false,
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier(strict): %v", err)
	}

	svcTok := signTestCFJWT(t, priv, kid, teamURL, aud, svcCN)
	otherTok := signTestCFJWT(t, priv, kid, teamURL, aud, "other-svc.access")

	// 1. Header-only allowlisted service token with bypass=true -> ProvenanceEdgeServiceToken
	req1 := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	req1.Header.Set(cfAccessHeader, svcTok)
	prov1, err := vBypass.VerifyRequest(req1)
	if err != nil || prov1 != ProvenanceEdgeServiceToken {
		t.Fatalf("expected ProvenanceEdgeServiceToken, got (%v, %v)", prov1, err)
	}

	// 2. Same allowlisted token but bypass=false -> ProvenanceBrowserSession
	prov2, err := vStrict.VerifyRequest(req1)
	if err != nil || prov2 != ProvenanceBrowserSession {
		t.Fatalf("expected ProvenanceBrowserSession when bypass=false, got (%v, %v)", prov2, err)
	}

	// 3. Non-allowlisted common_name with bypass=true -> ProvenanceBrowserSession
	req3 := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	req3.Header.Set(cfAccessHeader, otherTok)
	prov3, err := vBypass.VerifyRequest(req3)
	if err != nil || prov3 != ProvenanceBrowserSession {
		t.Fatalf("expected ProvenanceBrowserSession for non-allowlisted common_name, got (%v, %v)", prov3, err)
	}

	// 4. Allowlisted service token header + CF_Authorization cookie present -> unconditionally ProvenanceBrowserSession
	req4 := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	req4.Header.Set(cfAccessHeader, svcTok)
	req4.AddCookie(&http.Cookie{Name: cfAccessCookie, Value: svcTok})
	prov4, err := vBypass.VerifyRequest(req4)
	if err != nil || prov4 != ProvenanceBrowserSession {
		t.Fatalf("cookie presence must force ProvenanceBrowserSession, got (%v, %v)", prov4, err)
	}

	// 5. Allowlisted service token header + built-in dashboard session cookie -> unconditionally ProvenanceBrowserSession
	req5 := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	req5.Header.Set(cfAccessHeader, svcTok)
	req5.AddCookie(&http.Cookie{Name: dashboardSessionCookieName, Value: "some-cookie"})
	prov5, err := vBypass.VerifyRequest(req5)
	if err != nil || prov5 != ProvenanceBrowserSession {
		t.Fatalf("dashboard cookie presence must force ProvenanceBrowserSession, got (%v, %v)", prov5, err)
	}

	// 6. Pure CF Middleware rejects any Authorization header with 401 (Branch 2, no cookie fallback).
	req6 := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	req6.Header.Set("Authorization", "Bearer some-token")
	req6.Header.Set(cfAccessHeader, svcTok)
	rec6 := httptest.NewRecorder()
	vBypass.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec6, req6)
	if rec6.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Authorization header is sent to pure CF middleware, got %d", rec6.Code)
	}
}

func TestMultiAuthAndRoutePipelinePriorityMatrix(t *testing.T) {
	priv, kid, teamURL := setupTestCFJWKS(t)
	aud := "cf-aud-both"
	svcCN := "svc-ci.access"

	cfVerifier, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain:                  teamURL,
		Audience:                    aud,
		AllowServiceTokenCSRFBypass: true,
		AllowedServiceTokenIDs:      []string{svcCN},
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}

	oauthSrv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:                  "https://mcp.example.com",
		AdminPassword:              "super-secret-admin-pass-1234",
		SigningSecret:              []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIPrefixes: []string{"https://client.example.com/cb/"},
		Clients:                    []BuiltinOAuthClient{{ClientID: "dev-1"}},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}
	multiAuth, err := NewMultiAuthVerifier(cfVerifier, oauthSrv)
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}

	cfTok := signTestCFJWT(t, priv, kid, teamURL, aud, svcCN)

	// Issue a valid dashboard session cookie via IssueDashboardSessionCookie.
	cookieRec := httptest.NewRecorder()
	if err := oauthSrv.IssueDashboardSessionCookie(cookieRec, "/tasks", "dev-1", time.Hour); err != nil {
		t.Fatalf("IssueDashboardSessionCookie: %v", err)
	}
	dashCookies := cookieRec.Result().Cookies()
	if len(dashCookies) == 0 {
		t.Fatalf("expected dashboard session cookie")
	}

	// Issue a valid Bearer token by calling signToken directly (same package).
	bearerTok, err := oauthSrv.signAccessToken("dev-1", "", time.Now())
	if err != nil {
		t.Fatalf("issueAccessToken: %v", err)
	}

	pipeline, err := NewRouteAuthPipeline(RouteAuthPipelineConfig{
		LocalDevBypass:  false,
		Auth:            multiAuth,
		OAuthServer:     oauthSrv,
		AllowCFInBoth:   true,
		ExpectedOrigins: []string{"https://mcp.example.com"},
	})
	if err != nil {
		t.Fatalf("NewRouteAuthPipeline: %v", err)
	}

	// Zero-value AuthModeUnknown must be rejected fail-closed.
	if _, err := pipeline.Wrap(RouteAuthConfig{Mode: AuthModeUnknown}, true, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err == nil {
		t.Fatalf("expected AuthModeUnknown to be rejected fail-closed")
	}

	var seenProv Provenance
	echoHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenProv, _ = ProvenanceFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})

	globalHandler, err := pipeline.Wrap(RouteAuthConfig{Mode: AuthModeGlobal}, true, echoHandler)
	if err != nil {
		t.Fatalf("Wrap(Global): %v", err)
	}
	dashAPIHandler, err := pipeline.Wrap(RouteAuthConfig{Mode: AuthModeDashboard}, true, echoHandler)
	if err != nil {
		t.Fatalf("Wrap(Dashboard API): %v", err)
	}
	dashPageHandler, err := pipeline.Wrap(RouteAuthConfig{Mode: AuthModeDashboard, UnauthRedirectTo: "/tasks/login"}, true, echoHandler)
	if err != nil {
		t.Fatalf("Wrap(Dashboard Page): %v", err)
	}

	// Case A: Global route - duplicate Authorization + valid CF cookie -> 401 (no CF fallback).
	reqA := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	reqA.Header.Add("Authorization", "Bearer "+bearerTok)
	reqA.Header.Add("Authorization", "Bearer "+bearerTok)
	reqA.AddCookie(&http.Cookie{Name: cfAccessCookie, Value: cfTok})
	recA := httptest.NewRecorder()
	globalHandler.ServeHTTP(recA, reqA)
	if recA.Code != http.StatusUnauthorized {
		t.Fatalf("duplicate Authorization must fail with 401 (no CF fallback), got %d", recA.Code)
	}

	// Case B: Global route - valid Bearer POST without CSRF headers -> 200 with ProvenanceBearer.
	reqB := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	reqB.Header.Set("Authorization", "Bearer "+bearerTok)
	recB := httptest.NewRecorder()
	globalHandler.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusOK || seenProv != ProvenanceBearer {
		t.Fatalf("valid Bearer POST expected 200/ProvenanceBearer, got %d/%v", recB.Code, seenProv)
	}

	// Case C: Global route - valid CF Edge Service Token header POST without CSRF headers -> 200 with ProvenanceEdgeServiceToken.
	reqC := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/mcp", nil)
	reqC.Header.Set(cfAccessHeader, cfTok)
	recC := httptest.NewRecorder()
	globalHandler.ServeHTTP(recC, reqC)
	if recC.Code != http.StatusOK || seenProv != ProvenanceEdgeServiceToken {
		t.Fatalf("valid CF service token POST expected 200/ProvenanceEdgeServiceToken, got %d/%v", recC.Code, seenProv)
	}

	// Case D: Dashboard API - invalid/tampered built-in session cookie + valid CF cookie -> 401 (NO CF fallback!).
	reqD := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/tasks/api", nil)
	reqD.AddCookie(&http.Cookie{Name: dashboardSessionCookieName, Value: "tampered.invalid.cookie"})
	reqD.AddCookie(&http.Cookie{Name: cfAccessCookie, Value: cfTok})
	recD := httptest.NewRecorder()
	dashAPIHandler.ServeHTTP(recD, reqD)
	if recD.Code != http.StatusUnauthorized {
		t.Fatalf("invalid built-in session cookie must return 401 without CF fallback, got %d", recD.Code)
	}

	// Case E: Dashboard API - valid built-in session cookie POST without Origin/Sec-Fetch-Site -> 403 CSRF.
	reqE := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/tasks/api/bg-1/kill", nil)
	for _, c := range dashCookies {
		reqE.AddCookie(c)
	}
	recE := httptest.NewRecorder()
	dashAPIHandler.ServeHTTP(recE, reqE)
	if recE.Code != http.StatusForbidden {
		t.Fatalf("dashboard cookie POST without CSRF headers expected 403, got %d", recE.Code)
	}

	// Case F: Dashboard API - valid built-in session cookie POST with matching Origin -> 200 ProvenanceBrowserSession.
	reqF := httptest.NewRequest(http.MethodPost, "https://mcp.example.com/tasks/api/bg-1/kill", nil)
	reqF.Header.Set("Origin", "https://mcp.example.com")
	for _, c := range dashCookies {
		reqF.AddCookie(c)
	}
	recF := httptest.NewRecorder()
	dashAPIHandler.ServeHTTP(recF, reqF)
	if recF.Code != http.StatusOK || seenProv != ProvenanceBrowserSession {
		t.Fatalf("dashboard cookie POST with matching Origin expected 200/ProvenanceBrowserSession, got %d/%v", recF.Code, seenProv)
	}

	// Case G: Dashboard Page - unauthenticated GET redirects 303 to /tasks/login.
	reqG := httptest.NewRequest(http.MethodGet, "https://mcp.example.com/tasks", nil)
	recG := httptest.NewRecorder()
	dashPageHandler.ServeHTTP(recG, reqG)
	if recG.Code != http.StatusSeeOther || recG.Header().Get("Location") != "/tasks/login" {
		t.Fatalf("unauthenticated dashboard page expected 303 -> /tasks/login, got %d (%q)", recG.Code, recG.Header().Get("Location"))
	}
}
