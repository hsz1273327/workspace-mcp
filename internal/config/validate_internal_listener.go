package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
)

func validateInternalListenerConfig(srv ServerConfig, auth AuthConfig) error {
	il := srv.InternalListener
	listenAddr := strings.TrimSpace(il.ListenAddr)

	rawMode := strings.ToLower(strings.TrimSpace(il.AuthMode))
	if rawMode != "" && rawMode != "bearer" && rawMode != "bypass" {
		return fmt.Errorf("invalid server.internal_listener.auth_mode %q (must be bearer or bypass)", il.AuthMode)
	}

	if listenAddr == "" {
		return validateEnvVarName(il.BearerTokenEnv, "server.internal_listener.bearer_token_env", false)
	}

	internalHost, internalPort, err := parseInternalListenAddr(listenAddr)
	if err != nil {
		return err
	}
	if err := validateDistinctListenerPort(srv.ListenAddr, internalPort); err != nil {
		return err
	}

	mode := rawMode
	if mode == "" {
		mode = "bearer"
	}
	if err := validateInternalBindHost(internalHost, mode, il.AllowWildcardBind); err != nil {
		return err
	}

	if mode == "bearer" {
		if err := validateEnvVarName(il.BearerTokenEnv, "server.internal_listener.bearer_token_env", true); err != nil {
			return err
		}
	} else {
		if err := validateEnvVarName(il.BearerTokenEnv, "server.internal_listener.bearer_token_env", false); err != nil {
			return err
		}
	}

	if err := validateInternalListenerClientID(il.ClientID, auth); err != nil {
		return err
	}
	for _, allowedHost := range il.AllowedHosts {
		if err := validateAllowedHost(allowedHost); err != nil {
			return fmt.Errorf("invalid server.internal_listener.allowed_hosts entry %q: %w", allowedHost, err)
		}
	}
	for _, rawOrigin := range il.AllowedOrigins {
		trimmed := strings.TrimSpace(rawOrigin)
		if trimmed == "" {
			return errors.New("server.internal_listener.allowed_origins entries cannot be empty")
		}
		if _, err := netguard.InternalStrictOrigin(trimmed); err != nil {
			return fmt.Errorf("invalid server.internal_listener.allowed_origins entry %q: %w", rawOrigin, err)
		}
	}
	return nil
}

func parseInternalListenAddr(listenAddr string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid server.internal_listener.listen_addr %q: %w", listenAddr, err)
	}
	host = strings.TrimSpace(host)
	portStr = strings.TrimSpace(portStr)
	if host == "" {
		return "", 0, fmt.Errorf("invalid server.internal_listener.listen_addr %q: explicit bind host is required (e.g. 127.0.0.1:8081)", listenAddr)
	}
	portNum, err := parseStrictPort(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid server.internal_listener.listen_addr %q: %w", listenAddr, err)
	}
	return host, portNum, nil
}

func parseStrictPort(portStr string) (int, error) {
	//Why: Reject signed (+8080) or zero-padded (08080) port strings so equivalent
	// port representations cannot bypass distinct-port checks against the primary listener.
	if portStr == "" || (len(portStr) > 1 && portStr[0] == '0') {
		return 0, fmt.Errorf("invalid port %q", portStr)
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, fmt.Errorf("invalid port %q", portStr)
		}
	}
	portNum, err := strconv.Atoi(portStr)
	//Why: Reject port 0 in server.internal_listener.listen_addr because ephemeral ports
	// break deterministic Host/Origin pinning and distinct-port conflict checks at startup.
	if err != nil || portNum < 1 || portNum > 65535 {
		return 0, fmt.Errorf("invalid port %q (must be 1..65535)", portStr)
	}
	return portNum, nil
}

func validateDistinctListenerPort(primaryListenAddr string, internalPort int) error {
	_, primaryPortStr, err := net.SplitHostPort(strings.TrimSpace(primaryListenAddr))
	if err != nil {
		return nil
	}
	primaryPort, err := strconv.Atoi(strings.TrimSpace(primaryPortStr))
	if err != nil {
		return nil
	}
	//Why: Require a distinct port from the primary public listener so misconfigured
	// port sharing or overlapping wildcard/loopback binds cannot blur trust boundaries.
	if internalPort != 0 && primaryPort != 0 && internalPort == primaryPort {
		return fmt.Errorf("server.internal_listener.listen_addr port %d must be distinct from primary server.listen_addr (%q)", internalPort, primaryListenAddr)
	}
	return nil
}

func validateInternalBindHost(host, authMode string, allowWildcard bool) error {
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("server.internal_listener.listen_addr host %q must be localhost or a literal loopback/private IP address", host)
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return nil
	}
	if authMode == "bypass" {
		//Why: Local NAT/SNAT, Docker userland proxy, or minimal reverse proxies can make
		// external traffic appear from a private gateway IP without forwarding headers;
		// restrict auth_mode="bypass" strictly to loopback binds and require bearer auth
		// on all non-loopback private/CGNAT or wildcard interfaces.
		return fmt.Errorf("server.internal_listener.auth_mode=%q is only allowed on loopback listen addresses (localhost, 127.0.0.1, ::1); use auth_mode=\"bearer\" for non-loopback or wildcard bind %q", authMode, host)
	}
	if addr.IsUnspecified() {
		if !allowWildcard {
			return fmt.Errorf("server.internal_listener.listen_addr host %q is a wildcard bind (forbidden with auth_mode=%q unless server.internal_listener.allow_wildcard_bind=true)", host, authMode)
		}
		return nil
	}
	if netguard.IsInternalListenerIP(addr) {
		return nil
	}
	return fmt.Errorf("server.internal_listener.listen_addr host %q must be a loopback (127.0.0.1, ::1) or private interface IP (RFC1918, ULA, or 100.64.0.0/10)", host)
}

func validateInternalListenerClientID(rawClientID string, auth AuthConfig) error {
	clientID := strings.TrimSpace(rawClientID)
	if len(auth.OAuth.Builtin.Clients) > 0 {
		//Why: When multi-client RBAC is active, ClientAuthorizer requires an authenticated
		// client_id in request context; require explicit mapping rather than silently failing
		// every internal tool call or bypassing per-client RBAC.
		if clientID == "" {
			return errors.New("server.internal_listener.client_id is required when auth.oauth.builtin.clients is configured")
		}
		if _, ok := auth.OAuth.Builtin.Clients[clientID]; !ok {
			return fmt.Errorf("server.internal_listener.client_id %q does not match any configured auth.oauth.builtin.clients entry", clientID)
		}
		return nil
	}
	if clientID != "" {
		return fmt.Errorf("server.internal_listener.client_id %q requires auth.oauth.builtin.clients to be configured", clientID)
	}
	return nil
}
