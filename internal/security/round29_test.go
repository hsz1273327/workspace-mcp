package security

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRound29ClientIPAllTrustedXFFReturnsLeftmost(t *testing.T) {
	res, err := NewClientIPResolver([]string{"10.0.0.0/8"}, "X-Forwarded-For")
	if err != nil {
		t.Fatalf("NewClientIPResolver: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "10.0.0.2:12345"
	req.Header.Set("X-Forwarded-For", "10.0.0.5, 10.0.0.1")
	if got := res.ClientIP(req); got != "10.0.0.5" {
		t.Fatalf("ClientIP() = %q, want leftmost trusted hop %q", got, "10.0.0.5")
	}
}

func TestRound29RefreshTokenRotationRollsBackMemoryOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	s := &BuiltinOAuthServer{
		stateFile:     filepath.Join(blocker, "state.json"),
		refreshTokens: make(map[string]refreshTokenRecord),
		nowFunc:       func() time.Time { return time.Unix(1700000000, 0) },
	}
	rawToken := "test-refresh-token-r29"
	tokHash := hashTokenHex(rawToken)
	s.refreshTokens[tokHash] = refreshTokenRecord{
		ClientID:  "client-1",
		Scope:     "mcp",
		ExpiresAt: time.Unix(1700003600, 0),
	}
	form := url.Values{"refresh_token": {rawToken}}
	req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	if ok := s.handleRefreshTokenGrant(rec, req, "client-1"); ok {
		t.Fatalf("expected handleRefreshTokenGrant to fail on unwritable stateFile")
	}
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if _, exists := s.refreshTokens[tokHash]; !exists {
		t.Fatalf("expected old refresh token to be restored in memory when state persistence fails")
	}
}
