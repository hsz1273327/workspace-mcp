package main

import (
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
		if il.AllowWildcardBind {
			logger.Warn("server.internal_listener auth_mode=bypass with allow_wildcard_bind=true is active; ensure firewall/network ACLs restrict access",
				"internal_listen_addr", il.ListenAddr,
				"client_id", il.ClientID,
			)
		} else {
			logger.Warn("server.internal_listener auth_mode=bypass is active; authentication is disabled on the isolated internal listener",
				"internal_listen_addr", il.ListenAddr,
				"client_id", il.ClientID,
			)
		}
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
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       srvCfg.ReadTimeout.Duration,
		WriteTimeout:      srvCfg.WriteTimeout.Duration,
		IdleTimeout:       srvCfg.IdleTimeout.Duration,
		MaxHeaderBytes:    64 << 10,
	}
}

// startDualListeners binds the primary (and optional internal) TCP listeners synchronously,
// wires both servers into shutdownOrch, and starts serving in background goroutines.
// If binding the secondary listener fails, the primary listener is closed before returning.
func startDualListeners(cfg *config.Config, primaryHandler, internalHandler http.Handler, shutdownOrch *ShutdownOrchestrator) (primaryAddr, internalAddr string, errCh <-chan error, err error) {
	primaryListenAddr := strings.TrimSpace(cfg.Server.ListenAddr)
	primaryLn, err := net.Listen("tcp", primaryListenAddr)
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
		internalLn, err = net.Listen("tcp", internalListenAddr)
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
