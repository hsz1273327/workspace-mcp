package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// NewHTTPHandler mounts the stateless Streamable HTTP MCP handler behind the configured
// authentication middleware, along with OAuth 2.0 metadata/endpoints and an unauthenticated
// health check endpoint.
func NewHTTPHandler(deps Dependencies) (http.Handler, error) {
	//Why: NewHTTPHandler discards *ServerRuntime, so starting SideloadModules here would
	// leak background workers/sockets with no way to StopAccepting/CancelActive/Close them.
	if len(deps.SideloadModules) > 0 {
		return nil, errors.New("NewHTTPHandler does not support SideloadModules; use NewHTTPRuntime to own module lifecycle")
	}
	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		return nil, err
	}
	return rt.Handler, nil
}

// NewHTTPRuntime constructs the MCP HTTP mux, starts optional sideload modules with
// reverse-order rollback on partial startup failure, and returns the ServerRuntime
// owning lifecycle hooks and the authoritative protected route list derived directly
// from registered mux routes.
func NewHTTPRuntime(deps Dependencies) (*ServerRuntime, error) {
	if deps.Auth == nil {
		return nil, errors.New("auth verifier is required")
	}
	authz, authzErr := resolveAuthorizer(deps)
	if authzErr != nil {
		return nil, fmt.Errorf("initialize client authorizer: %w", authzErr)
	}
	//Why: Derive all HTTP/auth/sideload wiring from the sealed RuntimePlan rather than
	// trusting a potentially mutated or divergent deps.Config.
	deps.Config = deps.Plan.Config()
	if deps.Config == nil {
		return nil, errors.New("sealed RuntimePlan config is unavailable")
	}
	srv, err := NewServer(deps)
	if err != nil {
		return nil, err
	}

	allowedHosts := deps.Config.Server.AllowedHosts
	mcpHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{
		Stateless: true,
		// Host allowlist enforcement is applied uniformly to all HTTP routes
		// (including loopback-only enforcement when allowed_hosts is empty)
		// by hostAllowlistMiddleware below.
		DisableLocalhostProtection: true,
	})

	mcpPath := deps.Config.Server.MCPPath
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}
	healthPath := deps.Config.Server.HealthPath
	if healthPath == "" {
		healthPath = "/healthz"
	}
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	mux := http.NewServeMux()
	registerIconRoutes(mux)
	mux.HandleFunc(healthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": ver,
		})
	})

	authMode := strings.ToLower(strings.TrimSpace(deps.Config.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	if !deps.Config.Auth.LocalDevBypass && (authMode == "oauth" || authMode == "both") {
		mcpNorm := strings.TrimRight(mcpPath, "/")
		if mcpNorm == "" {
			mcpNorm = "/"
		}
		prHandler := oauthProtectedResourceHandler(deps.Config.Auth.OAuth, mcpPath)
		mux.Handle("/.well-known/oauth-protected-resource", prHandler)
		//Why: Match validateServerEndpointPaths normalization so trailing slashes on mcp_path cannot diverge from reserved-route checks.
		if mcpNorm != "/" {
			mux.Handle("/.well-known/oauth-protected-resource"+mcpNorm, prHandler)
		}
		if deps.OAuthServer != nil {
			mux.Handle("/.well-known/oauth-authorization-server", deps.OAuthServer.AuthorizationServerMetadataHandler())
			mux.Handle("/oauth/authorize", deps.OAuthServer.AuthorizeHandler())
			mux.Handle("/oauth/token", deps.OAuthServer.TokenHandler())
		}
	}

	if deps.Preview != nil {
		mux.Handle(preview.URLPathPrefix, deps.Preview.HTTPHandler())
	}

	protectedRoutes := make([]string, 0, 8)
	registerProtected := func(pattern string, handler http.Handler) {
		mux.Handle(pattern, handler)
		protectedRoutes = append(protectedRoutes, pattern)
	}

	if deps.Subagent != nil && deps.Config.Sideload.Subagent.ReviewHTTP.Enabled {
		reviewHandler, revErr := NewReviewHTTPHandler(deps)
		if revErr != nil {
			return nil, revErr
		}
		reviewPath := strings.TrimSpace(deps.Config.Sideload.Subagent.ReviewHTTP.Path)
		if reviewPath == "" {
			reviewPath = "/v1/review"
		}
		//Why: Derive the authoritative protected route set directly from registered mux routes
		// so downstream Stage 2a-1 CSRF/auth guards never drift from Layer 0 config.
		registerProtected(reviewPath, reviewHandler)
	}

	protectedRoutes = append(protectedRoutes, registerTasksUIRoutes(mux, deps, authz)...)

	registerProtected(mcpPath, deps.Auth.Middleware(mcpHandler))

	startedMods, modErr := startSideloadModules(srv, mux, deps.SideloadModules)
	if modErr != nil {
		return nil, modErr
	}

	return newServerRuntime(hostAllowlistMiddleware(allowedHosts, healthPath, mux), protectedRoutes, startedMods), nil
}

type oauthProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

func oauthProtectedResourceHandler(oauth config.OAuthConfig, mcpPath string) http.Handler {
	publicBase := strings.TrimRight(strings.TrimSpace(oauth.PublicURL), "/")
	provider := strings.ToLower(strings.TrimSpace(oauth.Provider))
	if provider == "" {
		provider = "builtin"
	}
	authServer := publicBase
	if provider == "external" {
		authServer = strings.TrimRight(strings.TrimSpace(oauth.Issuer), "/")
	}
	meta := oauthProtectedResourceMetadata{
		Resource:               publicBase + mcpPath,
		AuthorizationServers:   []string{authServer},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        oauth.ScopesSupported,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(meta)
		}
	})
}

func hostAllowlistMiddleware(allowedHosts []string, healthPath string, next http.Handler) http.Handler {
	normalized := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed != "" {
			normalized[trimmed] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHostAllowed(r.Host, normalized) {
			next.ServeHTTP(w, r)
			return
		}
		// Preserve local container/systemd health probes (e.g. http://127.0.0.1:8080/healthz)
		// when server.allowed_hosts is explicitly configured for a public domain.
		if healthPath != "" && r.URL.Path == healthPath && (r.Method == http.MethodGet || r.Method == http.MethodHead) && isHostAllowed(r.Host, nil) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, fmt.Sprintf("Forbidden: invalid Host header %q", r.Host), http.StatusForbidden)
	})
}

func isHostAllowed(rawHost string, allowed map[string]struct{}) bool {
	trimmed := strings.ToLower(strings.TrimSpace(rawHost))
	if trimmed == "" {
		return false
	}
	hostname := trimmed
	hasPort := false
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		hostname = strings.ToLower(strings.TrimSpace(h))
		hasPort = true
	} else {
		hostname = strings.Trim(hostname, "[]")
	}

	if len(allowed) == 0 {
		return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
	}
	if _, ok := allowed[trimmed]; ok {
		return true
	}
	if _, ok := allowed[hostname]; ok {
		return true
	}
	//Why: Allow standard HTTP/HTTPS requests whose Host header omits default ports (:80/:443)
	// when server.allowed_hosts explicitly includes that default port, without loosening explicit
	// non-default port pinning.
	if !hasPort {
		if _, ok := allowed[net.JoinHostPort(hostname, "443")]; ok {
			return true
		}
		if _, ok := allowed[net.JoinHostPort(hostname, "80")]; ok {
			return true
		}
	}
	return false
}
