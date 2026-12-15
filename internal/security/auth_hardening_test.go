package security

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewOAuthVerifierRequiresTokenInfoURLForUserinfoOpaqueMode(t *testing.T) {
	base := OAuthOptions{
		PublicURL:       "https://mcp.example.com",
		Issuer:          "https://idp.example.com",
		Audience:        "mcp-aud",
		UserInfoURL:     "https://idp.example.com/userinfo",
		OpaqueTokenMode: "userinfo",
		AllowedSubjects: []string{"user-1"},
	}
	if _, err := NewOAuthVerifier(base); err == nil || !strings.Contains(err.Error(), "tokeninfo_url") {
		t.Fatalf("expected missing tokeninfo_url to be rejected for userinfo mode, got %v", err)
	}

	withTokenInfo := base
	withTokenInfo.TokenInfoURL = "https://idp.example.com/tokeninfo"
	if _, err := NewOAuthVerifier(withTokenInfo); err != nil {
		t.Fatalf("expected explicit tokeninfo_url to pass validation, got %v", err)
	}

	bypass := base
	bypass.LocalDevBypass = true
	if _, err := NewOAuthVerifier(bypass); err != nil {
		t.Fatalf("expected local_dev_bypass to allow userinfo mode without tokeninfo_url, got %v", err)
	}

	google := base
	google.Issuer = googleIssuerURL
	if _, err := NewOAuthVerifier(google); err != nil {
		t.Fatalf("expected Google issuer to auto-populate tokeninfo_url, got %v", err)
	}
}

func TestOAuthVerifierRejectsOpaqueWithoutTokenInfoURL(t *testing.T) {
	verifier, err := NewOAuthVerifier(OAuthOptions{
		LocalDevBypass:  true,
		PublicURL:       "https://mcp.example.com",
		Issuer:          "https://idp.example.com",
		Audience:        "mcp-aud",
		UserInfoURL:     "https://idp.example.com/userinfo",
		OpaqueTokenMode: "auto",
	})
	if err != nil {
		t.Fatalf("NewOAuthVerifier: %v", err)
	}
	if err := verifier.VerifyToken(context.Background(), "opaque-token-without-dots"); err == nil {
		t.Fatal("expected non-JWT opaque token without tokeninfo_url to be rejected")
	} else if !strings.Contains(err.Error(), "tokeninfo_url") {
		t.Fatalf("expected tokeninfo_url requirement error, got %v", err)
	}
}

func TestAllowOpaqueLookupEvictsOldestWhenSaturated(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	verifier := &OAuthVerifier{opaqueAttempts: make(map[string][]time.Time)}

	oldestIP := "198.51.100.1"
	for i := 0; i < maxOpaqueRateLimitKeys; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i+1)
		if i == 0 {
			ip = oldestIP
		}
		verifier.opaqueAttempts[ip] = []time.Time{now.Add(-30*time.Second + time.Duration(i)*time.Millisecond)}
	}
	if len(verifier.opaqueAttempts) != maxOpaqueRateLimitKeys {
		t.Fatalf("expected saturated opaque limiter map, got %d entries", len(verifier.opaqueAttempts))
	}

	newIP := "203.0.113.250"
	if !verifier.allowOpaqueLookup(newIP, now) {
		t.Fatal("expected new legitimate IP to be allowed after evicting oldest opaque bucket")
	}
	if _, exists := verifier.opaqueAttempts[oldestIP]; exists {
		t.Fatalf("expected oldest bucket %q to be evicted", oldestIP)
	}
	if _, exists := verifier.opaqueAttempts[newIP]; !exists {
		t.Fatalf("expected new IP %q to be admitted", newIP)
	}
	if len(verifier.opaqueAttempts) > maxOpaqueRateLimitKeys {
		t.Fatalf("expected opaque limiter map to remain capped at %d, got %d", maxOpaqueRateLimitKeys, len(verifier.opaqueAttempts))
	}
}

type stubBearerVerifier struct {
	validToken string
}

func (s *stubBearerVerifier) Middleware(next http.Handler) http.Handler { return next }
func (s *stubBearerVerifier) ResourceMetadataURL() string {
	return "https://mcp.example.com/.well-known/oauth-protected-resource"
}
func (s *stubBearerVerifier) VerifyToken(_ context.Context, rawToken string) error {
	if rawToken != s.validToken {
		return fmt.Errorf("invalid token")
	}
	return nil
}

func TestMultiAuthVerifierFallsBackToBearerOnStaleCFToken(t *testing.T) {
	cfVerifier, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain: "https://team.cloudflareaccess.com",
		Audience:   "cf-aud",
	})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	multi, err := NewMultiAuthVerifier(cfVerifier, &stubBearerVerifier{validToken: "valid-bearer-token"})
	if err != nil {
		t.Fatalf("NewMultiAuthVerifier: %v", err)
	}
	protected := multi.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, tc := range []struct {
		name    string
		prepare func(*http.Request)
	}{
		{
			name: "stale CF cookie plus valid bearer",
			prepare: func(r *http.Request) {
				r.AddCookie(&http.Cookie{Name: cfAccessCookie, Value: "stale-cf-token"})
				r.Header.Set("Authorization", "Bearer valid-bearer-token")
			},
		},
		{
			name: "invalid CF header plus valid bearer",
			prepare: func(r *http.Request) {
				r.Header.Set(cfAccessHeader, "not-a-jwt")
				r.Header.Set("Authorization", "Bearer valid-bearer-token")
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
			tc.prepare(req)
			rec := httptest.NewRecorder()
			protected.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("expected fallback to bearer auth to return 200, got %d body=%s", rec.Code, rec.Body.String())
			}
		})
	}

	// Invalid CF without any bearer credential must still be rejected as 401.
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader("{}"))
	req.AddCookie(&http.Cookie{Name: cfAccessCookie, Value: "stale-cf-token"})
	rec := httptest.NewRecorder()
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid CF token without bearer, got %d", rec.Code)
	}
}
