package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// buildInternalHTTPHandler constructs an isolated HTTP mux for the opt-in internal
// listener sharing the same *sdkmcp.Server instance without exposing OAuth endpoints
// or relaxing authentication on the primary public listener.
func buildInternalHTTPHandler(deps Dependencies, srv *sdkmcp.Server) (http.Handler, error) {
	il := deps.Config.Server.InternalListener
	if strings.TrimSpace(il.ListenAddr) == "" {
		return nil, nil
	}
	if deps.InternalAuth == nil {
		return nil, errors.New("internal listener auth middleware is required when server.internal_listener.listen_addr is set")
	}

	expectedOrigins, err := security.InternalExpectedOrigins(il.ListenAddr, il.AllowedOrigins)
	if err != nil {
		return nil, fmt.Errorf("resolve internal listener CSRF origins: %w", err)
	}
	pipeline, err := security.NewRouteAuthPipeline(security.RouteAuthPipelineConfig{
		LocalDevBypass:  false,
		Auth:            deps.InternalAuth,
		ExpectedOrigins: expectedOrigins,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize internal listener auth pipeline: %w", err)
	}

	mux := http.NewServeMux()
	registerRoute := func(pattern string, authCfg security.RouteAuthConfig, csrfProtected bool, handler http.Handler) error {
		if strings.TrimSpace(pattern) == "" {
			return errors.New("internal route pattern is required")
		}
		wrapped, wrapErr := pipeline.Wrap(authCfg, csrfProtected, handler)
		if wrapErr != nil {
			return fmt.Errorf("register internal route %q: %w", pattern, wrapErr)
		}
		mux.Handle(pattern, wrapped)
		return nil
	}

	mcpPath := normalizeMCPPath(deps.Config.Server.MCPPath)
	healthPath := normalizeHealthPath(deps.Config.Server.HealthPath)
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	if err := registerRoute(healthPath, security.RouteAuthConfig{Mode: security.AuthModeNone}, false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": ver,
		})
	})); err != nil {
		return nil, err
	}

	mcpHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{
		Stateless:                  true,
		DisableLocalhostProtection: true,
	})
	if err := registerRoute(mcpPath, security.RouteAuthConfig{Mode: security.AuthModeGlobal}, true, mcpHandler); err != nil {
		return nil, err
	}

	allowedHosts := resolveInternalAllowedHosts(il)
	//Why: Enforce internal-only RemoteAddr and reject reverse-proxy forwarding headers
	// outermost so public interfaces or misconfigured edge proxies pointing at the
	// internal port fail closed before any route, host, or auth check.
	return security.RequireInternalRemoteAddrMiddleware(security.RejectProxyHeadersMiddleware(hostAllowlistMiddleware(allowedHosts, healthPath, mux))), nil
}

func resolveInternalAllowedHosts(il config.InternalListenerConfig) []string {
	if len(il.AllowedHosts) > 0 {
		return il.AllowedHosts
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(il.ListenAddr))
	if err != nil {
		return nil
	}
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		addr = addr.Unmap().WithZone("")
		//Why: Only collapse standard loopback (127.0.0.1/::1) and wildcard binds to the
		// shared localhost/127.0.0.1/::1 allowlist; other loopback aliases (e.g. 127.0.0.2)
		// must pin their exact IP:port Host header so valid requests are not rejected with 403.
		if addr == netip.AddrFrom4([4]byte{127, 0, 0, 1}) || addr == netip.IPv6Loopback() || addr.IsUnspecified() {
			return nil
		}
		host = addr.String()
	}
	//Why: Pin private interface binds to their exact IP:port Host header by default to
	// prevent DNS rebinding on LAN interfaces when allowed_hosts is not explicitly set.
	return []string{net.JoinHostPort(host, port)}
}
