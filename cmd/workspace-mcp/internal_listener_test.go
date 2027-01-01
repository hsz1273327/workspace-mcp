package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestBuildInternalAuthMiddleware(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	cfgDisabled := config.Default()
	mw, err := buildInternalAuthMiddleware(cfgDisabled, logger)
	if err != nil || mw != nil {
		t.Fatalf("disabled internal listener: got mw=%v err=%v", mw, err)
	}

	cfgMissingEnv := config.Default()
	cfgMissingEnv.Server.InternalListener = config.InternalListenerConfig{
		ListenAddr:     "127.0.0.1:8081",
		AuthMode:       "bearer",
		BearerTokenEnv: "TEST_UNSET_INTERNAL_TOKEN_244",
	}
	if _, err := buildInternalAuthMiddleware(cfgMissingEnv, logger); err == nil {
		t.Fatalf("expected fail-closed error when bearer_token_env is unset")
	}

	t.Setenv("TEST_SHORT_INTERNAL_TOKEN_244", "too-short")
	cfgShort := config.Default()
	cfgShort.Server.InternalListener = config.InternalListenerConfig{
		ListenAddr:     "127.0.0.1:8081",
		AuthMode:       "bearer",
		BearerTokenEnv: "TEST_SHORT_INTERNAL_TOKEN_244",
	}
	if _, err := buildInternalAuthMiddleware(cfgShort, logger); err == nil {
		t.Fatalf("expected fail-closed error when bearer token is shorter than 32 bytes")
	}

	t.Setenv("TEST_SET_INTERNAL_TOKEN_244", "secret-token-244-0123456789abcdef0123456789")
	cfgBearer := config.Default()
	cfgBearer.Server.InternalListener = config.InternalListenerConfig{
		ListenAddr:     "127.0.0.1:8081",
		AuthMode:       "bearer",
		BearerTokenEnv: "TEST_SET_INTERNAL_TOKEN_244",
	}
	mw, err = buildInternalAuthMiddleware(cfgBearer, logger)
	if err != nil {
		t.Fatalf("buildInternalAuthMiddleware(bearer): %v", err)
	}
	if _, ok := mw.(*security.StaticBearerVerifier); !ok {
		t.Fatalf("expected *security.StaticBearerVerifier, got %T", mw)
	}

	cfgBypass := config.Default()
	cfgBypass.Server.InternalListener = config.InternalListenerConfig{
		ListenAddr: "127.0.0.1:8081",
		AuthMode:   "bypass",
	}
	mw, err = buildInternalAuthMiddleware(cfgBypass, logger)
	if err != nil {
		t.Fatalf("buildInternalAuthMiddleware(bypass): %v", err)
	}
	if _, ok := mw.(*security.InternalBypassVerifier); !ok {
		t.Fatalf("expected *security.InternalBypassVerifier, got %T", mw)
	}
}

func TestDualListenerStartupAndGracefulShutdown(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch := NewShutdownOrchestrator(logger)

	cfg := config.Default()
	cfg.Server.ListenAddr = "127.0.0.1:0"
	cfg.Server.InternalListener = config.InternalListenerConfig{
		ListenAddr: "127.0.0.1:0",
		AuthMode:   "bypass",
	}

	primaryHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	internalHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	primaryAddr, internalAddr, errCh, err := startDualListeners(cfg, primaryHandler, internalHandler, orch)
	if err != nil {
		t.Fatalf("startDualListeners: %v", err)
	}
	if primaryAddr == "" || internalAddr == "" || primaryAddr == internalAddr {
		t.Fatalf("expected two distinct bound addresses, got primary=%q internal=%q", primaryAddr, internalAddr)
	}

	client := &http.Client{Timeout: 2 * time.Second}
	respPub, err := client.Get("http://" + primaryAddr + "/mcp")
	if err != nil {
		t.Fatalf("GET primary: %v", err)
	}
	_ = respPub.Body.Close()
	if respPub.StatusCode != http.StatusUnauthorized {
		t.Fatalf("primary status = %d, want 401", respPub.StatusCode)
	}

	respInt, err := client.Get("http://" + internalAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET internal: %v", err)
	}
	_ = respInt.Body.Close()
	if respInt.StatusCode != http.StatusOK {
		t.Fatalf("internal status = %d, want 200", respInt.StatusCode)
	}

	res := orch.Shutdown()
	if res.HTTPShutdownErr != nil || !res.HTTPDrained {
		t.Fatalf("expected clean dual-listener shutdown, got err=%v drained=%v", res.HTTPShutdownErr, res.HTTPDrained)
	}

	select {
	case srvErr, ok := <-errCh:
		if ok && srvErr != nil {
			t.Fatalf("unexpected error from errCh after clean shutdown: %v", srvErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("expected errCh to close cleanly after shutdown")
	}

	// Both listeners must refuse new connections after shutdown.
	if conn, dialErr := net.DialTimeout("tcp", primaryAddr, 200*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		t.Fatalf("primary listener %s still accepting connections after shutdown", primaryAddr)
	}
	if conn, dialErr := net.DialTimeout("tcp", internalAddr, 200*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		t.Fatalf("internal listener %s still accepting connections after shutdown", internalAddr)
	}
}

func TestDualListenerSecondaryBindFailureRollsBackPrimary(t *testing.T) {
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen busy port: %v", err)
	}
	defer func() { _ = busyLn.Close() }()

	// Reserve a concrete free port for primary, then release it so we can verify rollback frees it.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen probe port: %v", err)
	}
	primaryPortAddr := probeLn.Addr().String()
	_ = probeLn.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	orch := NewShutdownOrchestrator(logger)
	cfg := config.Default()
	cfg.Server.ListenAddr = primaryPortAddr
	cfg.Server.InternalListener = config.InternalListenerConfig{
		ListenAddr: busyLn.Addr().String(),
		AuthMode:   "bypass",
	}

	_, _, _, startErr := startDualListeners(cfg, http.NotFoundHandler(), http.NotFoundHandler(), orch)
	if startErr == nil {
		t.Fatalf("expected error when internal listener port is already in use")
	}
	reboundLn, rebindErr := net.Listen("tcp", primaryPortAddr)
	if rebindErr != nil {
		t.Fatalf("expected primary listener %s to be closed on secondary bind failure, got rebind err: %v", primaryPortAddr, rebindErr)
	}
	_ = reboundLn.Close()
}

func TestNewHTTPServerIdleTimeoutAndKeepAliveHeader(t *testing.T) {
	// Default config uses 120s IdleTimeout and advertises Keep-Alive: timeout=110.
	cfgDefault := config.Default().Server
	srv := newHTTPServer("127.0.0.1:0", cfgDefault, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if srv.IdleTimeout != 120*time.Second {
		t.Fatalf("default IdleTimeout = %v, want 120s", srv.IdleTimeout)
	}

	// Explicit IdleTimeout=0 preserves zero on http.Server (letting net/http fall back
	// to ReadTimeout=30s) and advertises Keep-Alive: timeout=20 below that 30s cutoff.
	cfgZeroIdle := config.Default().Server
	cfgZeroIdle.ReadTimeout = config.Duration{Duration: 30 * time.Second}
	cfgZeroIdle.IdleTimeout = config.Duration{Duration: 0}
	srvZeroIdle := newHTTPServer("127.0.0.1:0", cfgZeroIdle, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	if srvZeroIdle.IdleTimeout != 0 {
		t.Fatalf("explicit IdleTimeout=0 should remain 0, got %v", srvZeroIdle.IdleTimeout)
	}
	reqZeroIdle := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil)
	recZeroIdle := httptest.NewRecorder()
	srvZeroIdle.Handler.ServeHTTP(recZeroIdle, reqZeroIdle)
	if got := recZeroIdle.Header().Get("Keep-Alive"); got != "timeout=20" {
		t.Fatalf("explicit IdleTimeout=0 with ReadTimeout=30s Keep-Alive = %q, want %q", got, "timeout=20")
	}

	// Zero IdleTimeout and zero ReadTimeout stays disabled (0).
	cfgAllZero := config.Default().Server
	cfgAllZero.ReadTimeout = config.Duration{Duration: 0}
	cfgAllZero.IdleTimeout = config.Duration{Duration: 0}
	srvZero := newHTTPServer("127.0.0.1:0", cfgAllZero, http.NotFoundHandler())
	if srvZero.IdleTimeout != 0 {
		t.Fatalf("IdleTimeout = %v, want 0 when both IdleTimeout and ReadTimeout are 0", srvZero.IdleTimeout)
	}

	// HTTP/1.1 keep-alive response advertises Keep-Alive: timeout=110 (< 120s IdleTimeout).
	req11 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil)
	rec11 := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec11, req11)
	if got := rec11.Header().Get("Keep-Alive"); got != "timeout=110" {
		t.Fatalf("HTTP/1.1 Keep-Alive header = %q, want %q", got, "timeout=110")
	}

	// Connection: close (represented by r.Close in net/http) must omit Keep-Alive header.
	reqClose := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil)
	reqClose.Header.Set("Connection", "close")
	reqClose.Close = true
	recClose := httptest.NewRecorder()
	srv.Handler.ServeHTTP(recClose, reqClose)
	if got := recClose.Header().Get("Keep-Alive"); got != "" {
		t.Fatalf("Connection: close Keep-Alive header = %q, want empty", got)
	}

	// HTTP/2 must never emit hop-by-hop Keep-Alive header (RFC 9113).
	req2 := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil)
	req2.ProtoMajor, req2.ProtoMinor, req2.Proto = 2, 0, "HTTP/2.0"
	rec2 := httptest.NewRecorder()
	srv.Handler.ServeHTTP(rec2, req2)
	if got := rec2.Header().Get("Keep-Alive"); got != "" {
		t.Fatalf("HTTP/2 Keep-Alive header = %q, want empty", got)
	}

	// Boundary checks: advertised Keep-Alive must always stay strictly below IdleTimeout
	// and omit the header when no whole-second safety margin exists.
	cases := []struct {
		idle time.Duration
		want int
	}{
		{idle: 0, want: 0},
		{idle: 400 * time.Millisecond, want: 0},
		{idle: 999 * time.Millisecond, want: 0},
		{idle: time.Second, want: 0},
		{idle: 2 * time.Second, want: 1},
		{idle: 15 * time.Second, want: 7},
		{idle: 120 * time.Second, want: 110},
		{idle: 180 * time.Second, want: 170},
	}
	for _, tc := range cases {
		got := advertisedKeepAliveSeconds(tc.idle)
		if got != tc.want {
			t.Fatalf("advertisedKeepAliveSeconds(%v) = %d, want %d", tc.idle, got, tc.want)
		}
		if got > 0 && time.Duration(got)*time.Second >= tc.idle {
			t.Fatalf("advertisedKeepAliveSeconds(%v) = %ds must be strictly < IdleTimeout", tc.idle, got)
		}
	}
}

func TestDualListenerIdleConnectionReuseAndRecovery(t *testing.T) {
	t.Run("reuse_within_idle_timeout", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		orch := NewShutdownOrchestrator(logger)
		defer func() { _ = orch.Shutdown() }()

		cfg := config.Default()
		cfg.Server.ListenAddr = "127.0.0.1:0"
		cfg.Server.IdleTimeout = config.Duration{Duration: 5 * time.Second}

		primaryAddr, _, _, err := startDualListeners(cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), nil, orch)
		if err != nil {
			t.Fatalf("startDualListeners: %v", err)
		}

		tr := &http.Transport{
			MaxIdleConns:        2,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     10 * time.Second,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 2 * time.Second}

		doReq := func() (reused bool, keepAlive string) {
			req, err := http.NewRequest(http.MethodGet, "http://"+primaryAddr+"/healthz", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			trace := &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
			}
			resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
			if err != nil {
				t.Fatalf("client.Do: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			return reused, resp.Header.Get("Keep-Alive")
		}

		reused1, ka1 := doReq()
		if reused1 {
			t.Fatalf("first request unexpectedly reused a connection")
		}
		if ka1 != "timeout=2" {
			t.Fatalf("Keep-Alive = %q, want %q", ka1, "timeout=2")
		}

		time.Sleep(50 * time.Millisecond)
		reused2, _ := doReq()
		if !reused2 {
			t.Fatalf("second request within IdleTimeout did not reuse pooled connection")
		}
	})

	t.Run("expiry_recovers_with_fresh_connection", func(t *testing.T) {
		logger := slog.New(slog.NewTextHandler(io.Discard, nil))
		orch := NewShutdownOrchestrator(logger)
		defer func() { _ = orch.Shutdown() }()

		cfg := config.Default()
		cfg.Server.ListenAddr = "127.0.0.1:0"
		cfg.Server.IdleTimeout = config.Duration{Duration: 150 * time.Millisecond}

		primaryAddr, _, _, err := startDualListeners(cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}), nil, orch)
		if err != nil {
			t.Fatalf("startDualListeners: %v", err)
		}

		tr := &http.Transport{
			MaxIdleConns:        2,
			MaxIdleConnsPerHost: 2,
			IdleConnTimeout:     5 * time.Second,
		}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 2 * time.Second}

		doReq := func() (reused bool, keepAlive string) {
			req, err := http.NewRequest(http.MethodGet, "http://"+primaryAddr+"/healthz", nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			trace := &httptrace.ClientTrace{
				GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
			}
			resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
			if err != nil {
				t.Fatalf("client.Do: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			return reused, resp.Header.Get("Keep-Alive")
		}

		reused1, ka1 := doReq()
		if reused1 {
			t.Fatalf("first request unexpectedly reused a connection")
		}
		if ka1 != "" {
			t.Fatalf("sub-second IdleTimeout should omit Keep-Alive header, got %q", ka1)
		}

		// Wait past server IdleTimeout so the server closes the idle socket; the client must recover on a fresh socket.
		time.Sleep(350 * time.Millisecond)
		reused2, _ := doReq()
		if reused2 {
			t.Fatalf("request after server IdleTimeout expiry unexpectedly reused closed connection")
		}
	})
}
