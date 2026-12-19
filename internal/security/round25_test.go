package security

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBuiltinOAuth_ConcurrentDashboardLoginRateLimitAtomic(t *testing.T) {
	salt := []byte("0123456789abcdef")
	dk := pbkdf2SHA256([]byte("correct-admin-password"), salt, 10000, 32)
	hashed := fmt.Sprintf("pbkdf2-sha256:10000$%s$%s",
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(dk),
	)
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "default-client",
		AdminPassword:       hashed,
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	const total = 20
	var allowedCount atomic.Int32
	var limitedCount atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
			req.RemoteAddr = "203.0.113.50:12345"
			<-start
			rateLimited, ok := srv.VerifyDashboardLogin(req, "default-client", "wrong-password")
			if ok {
				t.Errorf("wrong password unexpectedly succeeded")
			}
			if rateLimited {
				limitedCount.Add(1)
			} else {
				allowedCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := int(allowedCount.Load()); got > builtinRateLimitMax {
		t.Fatalf("concurrent brute-force burst bypassed per-IP limit: allowed=%d max=%d", got, builtinRateLimitMax)
	}
	if got := int(limitedCount.Load()); got < total-builtinRateLimitMax {
		t.Fatalf("expected at least %d rate-limited responses, got %d", total-builtinRateLimitMax, got)
	}
}

func TestBuiltinOAuth_ConcurrentTokenRateLimitAtomic(t *testing.T) {
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		MCPPath:             "/mcp",
		ClientID:            "default-client",
		AdminPassword:       "admin-pass",
		SigningSecret:       []byte("0123456789abcdef0123456789abcdef"),
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	handler := srv.TokenHandler()
	total := builtinTokenRateLimitMax + 15
	var nonLimited atomic.Int32
	var limited atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			form := url.Values{}
			form.Set("grant_type", "authorization_code")
			form.Set("client_id", "default-client")
			form.Set("code", "bad-code")
			req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.RemoteAddr = "203.0.113.60:12345"
			rec := httptest.NewRecorder()
			<-start
			handler.ServeHTTP(rec, req)
			if rec.Code == http.StatusTooManyRequests {
				limited.Add(1)
			} else {
				nonLimited.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := int(nonLimited.Load()); got > builtinTokenRateLimitMax {
		t.Fatalf("concurrent token burst bypassed limit: nonLimited=%d max=%d", got, builtinTokenRateLimitMax)
	}
	if got := int(limited.Load()); got < total-builtinTokenRateLimitMax {
		t.Fatalf("expected at least %d 429 token responses, got %d", total-builtinTokenRateLimitMax, got)
	}
}
