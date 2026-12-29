package security

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"testing"
	"time"
)

const testInternalStaticBearerToken = "super-secret-internal-token-0123456789abcdef"

func TestStaticBearerVerifier(t *testing.T) {
	if _, err := NewStaticBearerVerifier("   ", ""); err == nil {
		t.Fatalf("expected error for empty static bearer token")
	}
	if _, err := NewStaticBearerVerifier("too-short-token", ""); err == nil {
		t.Fatalf("expected error for short static bearer token (< 32 bytes)")
	}
	for _, bad := range []string{
		"contains internal whitespace 0123456789abcdef",
		"contains\ttab-character-0123456789abcdef0123",
		"contains\nnewline-char-0123456789abcdef0123",
		"contains\x00null-byte-0123456789abcdef012345",
	} {
		if _, err := NewStaticBearerVerifier(bad, ""); err == nil {
			t.Fatalf("expected error for invalid static bearer token %q", bad)
		}
	}
	v, err := NewStaticBearerVerifier(testInternalStaticBearerToken, "local-dev")
	if err != nil {
		t.Fatalf("NewStaticBearerVerifier: %v", err)
	}

	var gotProv Provenance
	var gotBearer bool
	var gotClientID string
	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProv, _ = ProvenanceFromContext(r.Context())
		gotBearer = IsBearerAuthenticated(r.Context())
		gotClientID = OAuthClientIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	for _, tc := range []struct {
		name       string
		headers    []string
		wantStatus int
	}{
		{name: "missing header", wantStatus: http.StatusUnauthorized},
		{name: "wrong scheme", headers: []string{"Basic abc"}, wantStatus: http.StatusUnauthorized},
		{name: "wrong token", headers: []string{"Bearer wrong-token"}, wantStatus: http.StatusUnauthorized},
		{name: "duplicate headers", headers: []string{"Bearer " + testInternalStaticBearerToken, "Bearer extra"}, wantStatus: http.StatusUnauthorized},
		{name: "valid token", headers: []string{"Bearer " + testInternalStaticBearerToken}, wantStatus: http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			for _, h := range tc.headers {
				req.Header.Add("Authorization", h)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}

	if gotProv != ProvenanceBearer || !gotBearer || gotClientID != "local-dev" {
		t.Fatalf("unexpected auth context: prov=%s bearer=%v clientID=%q", gotProv, gotBearer, gotClientID)
	}
}

func TestStaticBearerVerifierRateLimit(t *testing.T) {
	v, err := NewStaticBearerVerifier(testInternalStaticBearerToken, "local-dev")
	if err != nil {
		t.Fatalf("NewStaticBearerVerifier: %v", err)
	}
	now := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	v.nowFunc = func() time.Time { return now }

	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Legitimate authenticated traffic beyond the failure limit is never throttled.
	for i := 0; i < internalBearerRateLimitMax+5; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "192.168.1.50:54321"
		req.Header.Set("Authorization", "Bearer "+testInternalStaticBearerToken)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("valid request %d: got %d, want 200", i, rec.Code)
		}
	}

	// Brute-force failures from a single IP hit 429 with Retry-After once the window limit is reached.
	for i := 0; i < internalBearerRateLimitMax; i++ {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = "192.168.1.99:40000"
		req.Header.Set("Authorization", "Bearer wrong-attempt")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("failed attempt %d: got %d, want 401", i, rec.Code)
		}
	}

	throttledReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	throttledReq.RemoteAddr = "192.168.1.99:40001"
	throttledReq.Header.Set("Authorization", "Bearer "+testInternalStaticBearerToken)
	throttledRec := httptest.NewRecorder()
	handler.ServeHTTP(throttledRec, throttledReq)
	if throttledRec.Code != http.StatusTooManyRequests {
		t.Fatalf("throttled IP: got %d, want 429", throttledRec.Code)
	}
	if throttledRec.Header().Get("Retry-After") != internalBearerRetryAfterSecs {
		t.Fatalf("Retry-After = %q, want %q", throttledRec.Header().Get("Retry-After"), internalBearerRetryAfterSecs)
	}

	// Another IP remains unaffected.
	otherReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	otherReq.RemoteAddr = "192.168.1.51:54321"
	otherReq.Header.Set("Authorization", "Bearer "+testInternalStaticBearerToken)
	otherRec := httptest.NewRecorder()
	handler.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusOK {
		t.Fatalf("unaffected IP: got %d, want 200", otherRec.Code)
	}

	// Advancing past the sliding window lifts the 429 block.
	now = now.Add(internalBearerRateWindow + time.Second)
	recoveredReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	recoveredReq.RemoteAddr = "192.168.1.99:40002"
	recoveredReq.Header.Set("Authorization", "Bearer "+testInternalStaticBearerToken)
	recoveredRec := httptest.NewRecorder()
	handler.ServeHTTP(recoveredRec, recoveredReq)
	if recoveredRec.Code != http.StatusOK {
		t.Fatalf("recovered IP after window expiry: got %d, want 200", recoveredRec.Code)
	}
}

func TestStaticBearerVerifierConcurrentValidBurst(t *testing.T) {
	v, err := NewStaticBearerVerifier(testInternalStaticBearerToken, "local-dev")
	if err != nil {
		t.Fatalf("NewStaticBearerVerifier: %v", err)
	}

	const workers = internalBearerRateLimitMax + 15
	gate := make(chan struct{})
	entered := make(chan struct{}, workers)
	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-gate
		w.WriteHeader(http.StatusOK)
	}))

	errCh := make(chan int, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.RemoteAddr = "127.0.0.1:54321"
			req.Header.Set("Authorization", "Bearer "+testInternalStaticBearerToken)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				errCh <- rec.Code
			}
		}()
	}

	for i := 0; i < workers; i++ {
		<-entered
	}
	close(gate)
	wg.Wait()
	close(errCh)
	for code := range errCh {
		t.Fatalf("concurrent valid request failed with status %d, want 200", code)
	}
}

func TestInternalBypassVerifier(t *testing.T) {
	v := NewInternalBypassVerifier("local-dev")
	var gotProv Provenance
	var gotClientID string
	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotProv, _ = ProvenanceFromContext(r.Context())
		gotClientID = OAuthClientIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || gotProv != ProvenanceLocalDevBypass || gotClientID != "local-dev" {
		t.Fatalf("unexpected bypass result: code=%d prov=%s clientID=%q", rec.Code, gotProv, gotClientID)
	}
}

func TestRejectProxyHeadersMiddleware(t *testing.T) {
	handler := RejectProxyHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, hdr := range []string{
		"CF-Connecting-IP",
		"CF-Connecting-IPv6",
		"True-Client-IP",
		"X-Client-IP",
		"X-Real-IP",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"X-Forwarded-Port",
		"Forwarded",
	} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.Header.Set(hdr, "203.0.113.5")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("header %s: got status %d, want 403", hdr, rec.Code)
		}
	}

	cleanReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	cleanRec := httptest.NewRecorder()
	handler.ServeHTTP(cleanRec, cleanReq)
	if cleanRec.Code != http.StatusOK {
		t.Fatalf("clean request: got status %d, want 200", cleanRec.Code)
	}
}

func TestInternalExpectedOrigins(t *testing.T) {
	gotLoopback, err := InternalExpectedOrigins("127.0.0.1:8081", nil)
	if err != nil {
		t.Fatalf("InternalExpectedOrigins(loopback): %v", err)
	}
	wantLoopback := []string{"http://localhost:8081", "http://127.0.0.1:8081", "http://[::1]:8081"}
	if !reflect.DeepEqual(gotLoopback, wantLoopback) {
		t.Fatalf("loopback origins = %v, want %v", gotLoopback, wantLoopback)
	}

	gotLoopbackAlias, err := InternalExpectedOrigins("127.0.0.2:8081", nil)
	if err != nil {
		t.Fatalf("InternalExpectedOrigins(loopback alias): %v", err)
	}
	if !reflect.DeepEqual(gotLoopbackAlias, []string{"http://127.0.0.2:8081"}) {
		t.Fatalf("loopback alias origins = %v, want [http://127.0.0.2:8081]", gotLoopbackAlias)
	}

	gotLAN, err := InternalExpectedOrigins("192.168.1.10:8081", nil)
	if err != nil {
		t.Fatalf("InternalExpectedOrigins(LAN): %v", err)
	}
	if !reflect.DeepEqual(gotLAN, []string{"http://192.168.1.10:8081"}) {
		t.Fatalf("LAN origins = %v", gotLAN)
	}

	gotIPv6, err := InternalExpectedOrigins("[FD00:0:0:0::1]:8081", nil)
	if err != nil {
		t.Fatalf("InternalExpectedOrigins(ULA): %v", err)
	}
	if !reflect.DeepEqual(gotIPv6, []string{"http://[fd00::1]:8081"}) {
		t.Fatalf("ULA origins = %v", gotIPv6)
	}

	gotExplicit, err := InternalExpectedOrigins("0.0.0.0:8081", []string{"https://studio.local:3000", "http://127.0.0.1:3000", "http://192.168.1.20:3000", "http://[FD00:0:0:0::1]:3000"})
	wantExplicit := []string{"https://studio.local:3000", "http://127.0.0.1:3000", "http://192.168.1.20:3000", "http://[fd00::1]:3000"}
	if err != nil || !reflect.DeepEqual(gotExplicit, wantExplicit) {
		t.Fatalf("explicit origins = %v, err = %v", gotExplicit, err)
	}

	for _, bad := range []string{"http://studio.local:3000", "http://203.0.113.5:3000"} {
		if _, err := InternalExpectedOrigins("192.168.1.10:8081", []string{bad}); err == nil {
			t.Fatalf("expected invalid internal http origin %q to be rejected", bad)
		}
	}
}

func TestRequireInternalRemoteAddrMiddleware(t *testing.T) {
	handler := RequireInternalRemoteAddrMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, allowed := range []string{"127.0.0.1:54321", "[::1]:54321", "192.168.1.20:54321", "[fd00::2]:54321", "100.64.0.5:54321"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = allowed
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("allowed RemoteAddr %q: got %d, want 200", allowed, rec.Code)
		}
	}
	for _, blocked := range []string{"203.0.113.5:54321", "192.0.2.1:1234", "8.8.8.8:443", "", "not-an-ip"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		req.RemoteAddr = blocked
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("blocked RemoteAddr %q: got %d, want 403", blocked, rec.Code)
		}
	}
}
