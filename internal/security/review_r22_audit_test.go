package security

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestR22GlobalRateLimitBoundsConcurrentPasswordVerify(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		ClientID:            "test-client",
		AdminPassword:       "super-secret-admin-password-123",
		AllowedRedirectURIs: []string{"https://client.example.com/callback"},
		Now:                 func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// Saturate the global failed-login sliding window across distinct IPs.
	srv.mu.Lock()
	for i := 0; i < builtinGlobalRateLimitMax; i++ {
		srv.globalFailedLogins = append(srv.globalFailedLogins, now)
	}
	srv.mu.Unlock()

	var verifyCalls atomic.Int32
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	srv.verifyPasswordFn = func(password, configured string) bool {
		if verifyCalls.Add(1) == 1 {
			entered <- struct{}{}
			<-release
		}
		return verifyPassword(password, configured)
	}

	// First rotating-IP attempt enters the single global verification slot and blocks.
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		req := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
		req.RemoteAddr = "198.51.100.1:12345"
		limited, ok := srv.VerifyDashboardLogin(req, "test-client", "wrong-password")
		if !limited || ok {
			t.Errorf("first failed global-limited attempt: got (limited=%v, ok=%v), want (true, false)", limited, ok)
		}
	}()
	<-entered

	// Concurrent dashboard login from another IP must fail fast without calling verifyPasswordFn.
	req2 := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	req2.RemoteAddr = "198.51.100.2:12345"
	if limited, ok := srv.VerifyDashboardLogin(req2, "test-client", "wrong-password-2"); !limited || ok {
		t.Fatalf("concurrent dashboard attempt: got (limited=%v, ok=%v), want (true, false)", limited, ok)
	}

	// Concurrent /oauth/authorize POST from another IP must also return 429 without calling verifyPasswordFn.
	csrfRec := httptest.NewRecorder()
	csrfTok, err := srv.issueCSRFCookie(csrfRec)
	if err != nil {
		t.Fatalf("issueCSRFCookie: %v", err)
	}
	form := url.Values{
		"client_id":             {"test-client"},
		"redirect_uri":          {"https://client.example.com/callback"},
		"response_type":         {"code"},
		"scope":                 {"mcp"},
		"code_challenge":        {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
		"csrf_token":            {csrfTok},
		"decision":              {"approve"},
		"password":              {"wrong-password-3"},
	}
	authReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authReq.RemoteAddr = "198.51.100.3:12345"
	for _, c := range csrfRec.Result().Cookies() {
		authReq.AddCookie(c)
	}
	authRec := httptest.NewRecorder()
	srv.AuthorizeHandler().ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusTooManyRequests {
		t.Fatalf("concurrent /oauth/authorize POST: got status %d, want 429", authRec.Code)
	}
	if got := verifyCalls.Load(); got != 1 {
		t.Fatalf("expected concurrent flood attempts to skip password verification, got %d calls (want 1)", got)
	}

	// Release the in-flight verification and confirm a single legitimate admin login still succeeds
	// and clears the global failure window.
	close(release)
	<-firstDone

	adminReq := httptest.NewRequest(http.MethodPost, "/tasks/login", nil)
	adminReq.RemoteAddr = "198.51.100.99:54321"
	limited, ok := srv.VerifyDashboardLogin(adminReq, "test-client", "super-secret-admin-password-123")
	if limited || !ok {
		t.Fatalf("legitimate admin login under global limit: got (limited=%v, ok=%v), want (false, true)", limited, ok)
	}
	if srv.isGlobalRateLimited() {
		t.Fatalf("expected successful admin login to clear global rate limit")
	}
}

func TestR22SaveStateFileRejectsSymlinkParentAndWritesPinned0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires POSIX symlink privileges")
	}
	baseDir := t.TempDir()
	realDir := filepath.Join(baseDir, "real-state")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("mkdir realDir: %v", err)
	}
	statePath := filepath.Join(realDir, "oauth_state.json")
	srv, err := NewBuiltinOAuthServer(BuiltinOAuthOptions{
		PublicURL:           "https://mcp.example.com",
		ClientID:            "test-client",
		AdminPassword:       "super-secret-admin-password-123",
		AllowedRedirectURIs: []string{"https://client.example.com/callback"},
		StateFile:           statePath,
	})
	if err != nil {
		t.Fatalf("NewBuiltinOAuthServer: %v", err)
	}

	// Normal save persists atomically via pinned os.Root with mode 0600.
	srv.mu.Lock()
	srv.refreshTokens["hash-1"] = refreshTokenRecord{
		ClientID:  "test-client",
		Scope:     "mcp",
		ExpiresAt: time.Now().Add(time.Hour),
	}
	saveErr := srv.saveStateFileLocked()
	srv.mu.Unlock()
	if saveErr != nil {
		t.Fatalf("saveStateFileLocked normal write failed: %v", saveErr)
	}
	info, err := os.Lstat(statePath)
	if err != nil {
		t.Fatalf("Lstat saved state file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("saved state file mode = %04o, want 0600", info.Mode().Perm())
	}

	// Reject writing when parent directory is replaced with a symlink.
	outsideDir := filepath.Join(baseDir, "outside")
	if err := os.MkdirAll(outsideDir, 0o700); err != nil {
		t.Fatalf("mkdir outsideDir: %v", err)
	}
	if err := os.RemoveAll(realDir); err != nil {
		t.Fatalf("remove realDir: %v", err)
	}
	if err := os.Symlink(outsideDir, realDir); err != nil {
		t.Fatalf("symlink parent dir: %v", err)
	}
	srv.mu.Lock()
	err = srv.saveStateFileLocked()
	srv.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlink parent rejection on save, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(outsideDir, "oauth_state.json")); !os.IsNotExist(statErr) {
		t.Fatalf("state file must not be written through symlinked parent directory")
	}

	// Reject writing when target state file itself is a symlink.
	if err := os.Remove(realDir); err != nil {
		t.Fatalf("remove symlink parent: %v", err)
	}
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatalf("recreate realDir: %v", err)
	}
	outsideTarget := filepath.Join(outsideDir, "victim.json")
	if err := os.Symlink(outsideTarget, statePath); err != nil {
		t.Fatalf("symlink target state file: %v", err)
	}
	srv.mu.Lock()
	err = srv.saveStateFileLocked()
	srv.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
		t.Fatalf("expected symlink target rejection on save, got: %v", err)
	}
	if _, statErr := os.Stat(outsideTarget); !os.IsNotExist(statErr) {
		t.Fatalf("symlink target outside state dir must not be created")
	}
}
