package security

import (
	"context"
	"fmt"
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
