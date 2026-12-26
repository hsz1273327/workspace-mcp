package config

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

func containsCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isValidRuntimeMode(mode string) bool {
	switch mode {
	case "auto", "direct", "devcontainer":
		return true
	default:
		return false
	}
}

func validateHTTPTargetURL(rawURL, fieldName string) error {
	for i := 0; i < len(rawURL); i++ {
		c := rawURL[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("%s contains invalid control or whitespace characters", fieldName)
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%s must be a valid http:// or https:// URL", fieldName)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain embedded credentials; use sync_basic_auth_* or sync_bearer_token_env instead", fieldName)
	}
	return nil
}

func isCleanEndpointPath(p string, allowRoot bool) bool {
	if !strings.HasPrefix(p, "/") || containsCRLF(p) || strings.ContainsAny(p, " \t?#{}\\") {
		return false
	}
	if !allowRoot && p == "/" {
		return false
	}
	return path.Clean(p) == p
}

func validateServerEndpointPaths(srv ServerConfig) error {
	mcpPath := strings.TrimSpace(srv.MCPPath)
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !isCleanEndpointPath(mcpPath, true) {
		return fmt.Errorf("invalid server.mcp_path %q: must be a clean path starting with '/'", srv.MCPPath)
	}
	mcpNorm := strings.TrimRight(mcpPath, "/")
	if mcpNorm == "" {
		mcpNorm = "/"
	}

	healthPath := strings.TrimSpace(srv.HealthPath)
	if healthPath == "" {
		healthPath = "/healthz"
	}
	if !isCleanEndpointPath(healthPath, false) {
		return fmt.Errorf("invalid server.health_path %q: must be a clean non-root path starting with '/'", srv.HealthPath)
	}
	healthNorm := strings.TrimRight(healthPath, "/")

	if mcpNorm == healthNorm {
		return fmt.Errorf("server.mcp_path %q and server.health_path %q must not collide", mcpPath, healthPath)
	}

	reservedFixed := []string{
		"/favicon.ico",
		"/icon.svg",
		"/icon.png",
		"/apple-touch-icon.png",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/oauth/authorize",
		"/oauth/token",
	}
	if mcpNorm != "/" {
		reservedFixed = append(reservedFixed, "/.well-known/oauth-protected-resource"+mcpNorm)
	}
	checkReserved := func(fieldName, rawVal, norm string) error {
		for _, r := range reservedFixed {
			if norm == r {
				return fmt.Errorf("%s %q conflicts with reserved server endpoint %q", fieldName, rawVal, r)
			}
		}
		if norm == "/preview" || strings.HasPrefix(norm, "/preview/") {
			return fmt.Errorf("%s %q conflicts with reserved /preview/ route prefix", fieldName, rawVal)
		}
		return nil
	}
	if err := checkReserved("server.mcp_path", srv.MCPPath, mcpNorm); err != nil {
		return err
	}
	if err := checkReserved("server.health_path", srv.HealthPath, healthNorm); err != nil {
		return err
	}

	if srv.TasksUIEnabled {
		tp := strings.TrimSpace(srv.TasksPath)
		if tp == "" {
			tp = "/tasks"
		}
		if !isCleanEndpointPath(tp, false) {
			return fmt.Errorf("invalid server.tasks_path %q: must be a clean non-root path starting with '/'", srv.TasksPath)
		}
		cleanTP := strings.TrimRight(tp, "/")
		if err := checkReserved("server.tasks_path", srv.TasksPath, cleanTP); err != nil {
			return err
		}
		if cleanTP == mcpNorm || strings.HasPrefix(mcpNorm, cleanTP+"/") {
			return fmt.Errorf("server.tasks_path %q must not collide with mcp_path %q", srv.TasksPath, mcpPath)
		}
		if cleanTP == healthNorm || strings.HasPrefix(healthNorm, cleanTP+"/") {
			return fmt.Errorf("server.tasks_path %q must not collide with health_path %q", srv.TasksPath, healthPath)
		}
	}
	return nil
}
