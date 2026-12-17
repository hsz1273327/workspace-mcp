package security

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFormatSpilledLog_NeverExceedsMaxInlineBytes(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "spilled.log")
	// Mix ASCII and multi-byte UTF-8 characters so both boundaries are exercised.
	content := strings.Repeat("abc界xyz", 200)
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	const maxInline = 100
	p := NewOutputProcessor(dir, maxInline, nil)
	formatted, truncated, err := p.FormatSpilledLog(logPath, int64(len(content)))
	if err != nil {
		t.Fatalf("FormatSpilledLog: %v", err)
	}
	if !truncated {
		t.Fatal("expected truncated=true")
	}
	markerStart := strings.Index(formatted, "\n... [")
	markerEnd := strings.Index(formatted, "] ...\n")
	if markerStart < 0 || markerEnd < 0 {
		t.Fatalf("expected truncation marker in output, got %q", formatted)
	}
	head := formatted[:markerStart]
	tail := formatted[markerEnd+len("] ...\n"):]
	if len(head)+len(tail) > maxInline {
		t.Fatalf("head(%d) + tail(%d) = %d exceeds maxInlineBytes=%d", len(head), len(tail), len(head)+len(tail), maxInline)
	}
	if !utf8.ValidString(head) || !utf8.ValidString(tail) {
		t.Fatalf("expected valid UTF-8 in head and tail")
	}
}

func TestMultiAuthVerifier_SetsBearerContextOnlyWhenBearerAuthenticates(t *testing.T) {
	cf, err := NewCFJWTVerifier(AuthOptions{
		TeamDomain: "example.cloudflareaccess.com",
		Audience:   "aud-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	stub := &stubBearerVerifier{validToken: "valid-token"}
	multi, err := NewMultiAuthVerifier(cf, stub)
	if err != nil {
		t.Fatal(err)
	}

	var gotBearer bool
	h := multi.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBearer = IsBearerAuthenticated(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/tasks/api/bg-1/kill", nil)
	req.AddCookie(&http.Cookie{Name: "CF_Authorization", Value: "invalid.jwt.token"})
	req.Header.Set("Authorization", "Bearer valid-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 when falling back from invalid CF cookie to valid Bearer, got %d body=%s", rec.Code, rec.Body.String())
	}
	if !gotBearer {
		t.Fatal("expected IsBearerAuthenticated(ctx)==true after Bearer fallback authentication")
	}
}
