package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	tcpKeepAliveIdle         = 15 * time.Second
	tcpKeepAliveInterval     = 5 * time.Second
	tcpKeepAliveCount        = 3
	defaultServerIdleTimeout = 120 * time.Second
	keepAliveHeaderMargin    = 10 * time.Second
)

func listenTCP(addr string) (net.Listener, error) {
	lc := net.ListenConfig{
		KeepAliveConfig: net.KeepAliveConfig{
			Enable:   true,
			Idle:     tcpKeepAliveIdle,
			Interval: tcpKeepAliveInterval,
			Count:    tcpKeepAliveCount,
		},
	}
	return lc.Listen(context.Background(), "tcp", addr)
}

func resolveHTTPIdleTimeout(srvCfg config.ServerConfig) time.Duration {
	if srvCfg.IdleTimeout.Duration > 0 {
		return srvCfg.IdleTimeout.Duration
	}
	if srvCfg.ReadTimeout.Duration > 0 {
		// Prevent Go's http.Server from silently falling back to ReadTimeout (30s)
		// for idle keep-alive connections when IdleTimeout is left at 0.
		if srvCfg.ReadTimeout.Duration > defaultServerIdleTimeout {
			return srvCfg.ReadTimeout.Duration
		}
		return defaultServerIdleTimeout
	}
	return 0
}

func advertisedKeepAliveSeconds(idleTimeout time.Duration) int {
	if idleTimeout <= 0 {
		return 0
	}
	advertised := idleTimeout - keepAliveHeaderMargin
	if idleTimeout <= keepAliveHeaderMargin+5*time.Second {
		advertised = idleTimeout / 2
	}
	sec := int(advertised / time.Second)
	if sec < 1 {
		return 1
	}
	return sec
}

func requestWantsClose(r *http.Request) bool {
	if r.Close {
		return true
	}
	for _, val := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "close") {
				return true
			}
		}
	}
	return false
}

// keepAliveHeaderMiddleware advertises Keep-Alive: timeout=<N> on HTTP/1.1 persistent
// responses with a safety margin below http.Server.IdleTimeout so reverse proxies and
// pooled clients retire idle sockets before the server sends FIN. Never emitted on HTTP/2.
func keepAliveHeaderMiddleware(idleTimeout time.Duration, next http.Handler) http.Handler {
	sec := advertisedKeepAliveSeconds(idleTimeout)
	if sec <= 0 {
		return next
	}
	headerVal := fmt.Sprintf("timeout=%d", sec)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 1 && r.ProtoMinor == 1 && !requestWantsClose(r) {
			w.Header().Set("Keep-Alive", headerVal)
		}
		next.ServeHTTP(w, r)
	})
}

func buildInternalAuthMiddleware(cfg *config.Config, logger *slog.Logger) (security.HTTPMiddleware, error) {
	il := cfg.Server.InternalListener
	if strings.TrimSpace(il.ListenAddr) == "" {
		return nil, nil
	}
	mode := strings.ToLower(strings.TrimSpace(il.AuthMode))
	if mode == "" {
		mode = "bearer"
	}
	switch mode {
	case "bypass":
		logger.Warn("server.internal_listener auth_mode=bypass is active; authentication is disabled on the loopback internal listener",
			"internal_listen_addr", il.ListenAddr,
			"client_id", il.ClientID,
		)
		return security.NewInternalBypassVerifier(il.ClientID), nil
	case "bearer":
		envName := strings.TrimSpace(il.BearerTokenEnv)
		rawToken := strings.TrimSpace(os.Getenv(envName))
		if rawToken == "" {
			return nil, fmt.Errorf("internal listener bearer token env var %q is empty or unset", envName)
		}
		return security.NewStaticBearerVerifier(rawToken, il.ClientID)
	default:
		return nil, fmt.Errorf("unsupported server.internal_listener.auth_mode %q", il.AuthMode)
	}
}

func newHTTPServer(addr string, srvCfg config.ServerConfig, handler http.Handler) *http.Server {
	idleTimeout := resolveHTTPIdleTimeout(srvCfg)
	return &http.Server{
		Addr:              addr,
		Handler:           keepAliveHeaderMiddleware(idleTimeout, handler),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       srvCfg.ReadTimeout.Duration,
		WriteTimeout:      srvCfg.WriteTimeout.Duration,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    64 << 10,
	}
}

// startDualListeners binds the primary (and optional internal) TCP listeners synchronously,
// wires both servers into shutdownOrch, and starts serving in background goroutines.
// If binding the secondary listener fails, the primary listener is closed before returning.
func startDualListeners(cfg *config.Config, primaryHandler, internalHandler http.Handler, shutdownOrch *ShutdownOrchestrator) (primaryAddr, internalAddr string, errCh <-chan error, err error) {
	primaryListenAddr := strings.TrimSpace(cfg.Server.ListenAddr)
	primaryLn, err := listenTCP(primaryListenAddr)
	if err != nil {
		return "", "", nil, fmt.Errorf("listen primary %q: %w", primaryListenAddr, err)
	}
	primarySrv := newHTTPServer(primaryLn.Addr().String(), cfg.Server, primaryHandler)
	shutdownOrch.WireHTTPServer(primarySrv)

	var internalLn net.Listener
	var internalSrv *http.Server
	internalListenAddr := strings.TrimSpace(cfg.Server.InternalListener.ListenAddr)
	if internalHandler != nil && internalListenAddr != "" {
		//Why: Bind the secondary listener synchronously before starting either Serve loop
		// so port conflicts or invalid interface IPs fail fast and roll back the primary socket.
		internalLn, err = listenTCP(internalListenAddr)
		if err != nil {
			_ = primaryLn.Close()
			return "", "", nil, fmt.Errorf("listen internal %q: %w", internalListenAddr, err)
		}
		internalSrv = newHTTPServer(internalLn.Addr().String(), cfg.Server, internalHandler)
		shutdownOrch.WireHTTPServer(internalSrv)
		internalAddr = internalLn.Addr().String()
	}

	outCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if serveErr := primarySrv.Serve(primaryLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			outCh <- fmt.Errorf("primary listener: %w", serveErr)
		}
	}()
	if internalSrv != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if serveErr := internalSrv.Serve(internalLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				outCh <- fmt.Errorf("internal listener: %w", serveErr)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(outCh)
	}()
	return primaryLn.Addr().String(), internalAddr, outCh, nil
}
