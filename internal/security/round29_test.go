package security

import (
	"fmt"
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
		signingSecret:   []byte("0123456789abcdef0123456789abcdef"),
		accessTokenTTL:  time.Hour,
		refreshTokenTTL: 24 * time.Hour,
		stateFile:       filepath.Join(blocker, "state.json"),
		refreshTokens:   make(map[string]refreshTokenRecord),
		nowFunc:         func() time.Time { return time.Unix(1700000000, 0) },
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
	if len(s.refreshTokens) != 1 {
		t.Fatalf("expected no leaked new refresh token in memory on failed rotation, got %d tokens", len(s.refreshTokens))
	}
}

func TestRound29IssueTokenPairRestoresEvictedTokenOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	now := time.Unix(1700000000, 0)
	s := &BuiltinOAuthServer{
		signingSecret:   []byte("0123456789abcdef0123456789abcdef"),
		accessTokenTTL:  time.Hour,
		refreshTokenTTL: 24 * time.Hour,
		stateFile:       filepath.Join(blocker, "state.json"),
		refreshTokens:   make(map[string]refreshTokenRecord, builtinMaxRefresh),
		nowFunc:         func() time.Time { return now },
	}
	oldestHash := hashTokenHex("oldest-token")
	s.refreshTokens[oldestHash] = refreshTokenRecord{
		ClientID:  "client-0",
		Scope:     "mcp",
		ExpiresAt: now.Add(time.Minute),
	}
	for i := 1; i < builtinMaxRefresh; i++ {
		s.refreshTokens[hashTokenHex(fmt.Sprintf("tok-%d", i))] = refreshTokenRecord{
			ClientID:  "client-other",
			Scope:     "mcp",
			ExpiresAt: now.Add(time.Duration(i+2) * time.Minute),
		}
	}
	rec := httptest.NewRecorder()
	s.issueTokenPair(rec, "client-new", "mcp")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	if _, exists := s.refreshTokens[oldestHash]; !exists {
		t.Fatalf("expected evicted oldest refresh token to be restored on persist failure")
	}
	if len(s.refreshTokens) != builtinMaxRefresh {
		t.Fatalf("refreshTokens len = %d, want %d", len(s.refreshTokens), builtinMaxRefresh)
	}
}
