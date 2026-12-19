package security

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuiltinOAuthGlobalRateLimit_AllowsValidAdminCredentialsWhileThrottlingInvalid(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:     "https://mcp.example.com",
		AdminPassword: "S3cur3-P@ssw0rd-Long!",
		SigningSecret: []byte("test-signing-secret-0123456789abcdef"),
		Clients: []BuiltinOAuthClient{
			{ClientID: "admin-cli", ClientSecret: "sec"},
		},
		AllowedRedirectURIs: []string{"https://client.example.com/cb"},
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// Simulate an unauthenticated distributed attack tripping the global failure threshold.
	for i := 0; i < builtinGlobalRateLimitMax; i++ {
		srv.recordFailedLogin(fmt.Sprintf("203.0.113.%d", i%250+1))
	}

	// An invalid password from an unseen IP must be rate-limited.
	badReq := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	badReq.RemoteAddr = "198.51.100.10:12345"
	if limited, ok := srv.VerifyDashboardLogin(badReq, "admin-cli", "wrong-pass"); !limited || ok {
		t.Fatalf("expected invalid login under global flood to be rateLimited=true, ok=false; got limited=%v ok=%v", limited, ok)
	}

	// Valid admin credentials from an unseen IP must NOT be locked out by the global flood.
	goodReq := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	goodReq.RemoteAddr = "198.51.100.20:12345"
	if limited, ok := srv.VerifyDashboardLogin(goodReq, "admin-cli", "S3cur3-P@ssw0rd-Long!"); limited || !ok {
		t.Fatalf("expected valid admin login under global flood to succeed (limited=false, ok=true); got limited=%v ok=%v", limited, ok)
	}
}

func TestFormatSpilledLog_PreservesHeadContentAfterEarlyBinaryByte(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "binary.log")
	// Put an invalid UTF-8 byte near the start followed by plenty of ASCII text.
	payload := append([]byte("AB\xffCD"), []byte(strings.Repeat("hello-world-", 30))...)
	if err := os.WriteFile(logPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	p := NewOutputProcessor(dir, 100, nil)
	formatted, truncated, err := p.FormatSpilledLog(logPath, int64(len(payload)))
	if err != nil {
		t.Fatalf("FormatSpilledLog: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncated=true")
	}
	markerIdx := strings.Index(formatted, "\n... [")
	if markerIdx < 0 {
		t.Fatalf("expected truncation marker, got %q", formatted)
	}
	head := formatted[:markerIdx]
	if !strings.Contains(head, "hello-world-") {
		t.Fatalf("expected head to retain content after early invalid byte, got %q", head)
	}
}
