package security

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestStaticBearerVerifier(t *testing.T) {
	if _, err := NewStaticBearerVerifier("   ", ""); err == nil {
		t.Fatalf("expected error for empty static bearer token")
	}
	v, err := NewStaticBearerVerifier("super-secret-internal-token", "local-dev")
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
		{name: "duplicate headers", headers: []string{"Bearer super-secret-internal-token", "Bearer extra"}, wantStatus: http.StatusUnauthorized},
		{name: "valid token", headers: []string{"Bearer super-secret-internal-token"}, wantStatus: http.StatusOK},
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

	for _, hdr := range []string{"CF-Connecting-IP", "X-Forwarded-For", "X-Forwarded-Host", "Forwarded"} {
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

	gotLAN, err := InternalExpectedOrigins("192.168.1.10:8081", nil)
	if err != nil {
		t.Fatalf("InternalExpectedOrigins(LAN): %v", err)
	}
	if !reflect.DeepEqual(gotLAN, []string{"http://192.168.1.10:8081"}) {
		t.Fatalf("LAN origins = %v", gotLAN)
	}

	gotIPv6, err := InternalExpectedOrigins("[fd00::1]:8081", nil)
	if err != nil {
		t.Fatalf("InternalExpectedOrigins(ULA): %v", err)
	}
	if !reflect.DeepEqual(gotIPv6, []string{"http://[fd00::1]:8081"}) {
		t.Fatalf("ULA origins = %v", gotIPv6)
	}

	gotExplicit, err := InternalExpectedOrigins("192.168.1.10:8081", []string{"https://studio.local:3000", "http://127.0.0.1:3000"})
	if err != nil || !reflect.DeepEqual(gotExplicit, []string{"https://studio.local:3000", "http://127.0.0.1:3000"}) {
		t.Fatalf("explicit origins = %v, err = %v", gotExplicit, err)
	}

	if _, err := InternalExpectedOrigins("192.168.1.10:8081", []string{"http://studio.local:3000"}); err == nil {
		t.Fatalf("expected non-loopback http origin to be rejected")
	}
}
