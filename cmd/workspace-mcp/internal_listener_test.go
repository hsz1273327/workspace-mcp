package main

import (
	"io"
	"log/slog"
	"net"
	"net/http"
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
