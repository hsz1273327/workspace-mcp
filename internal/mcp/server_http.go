package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// defaultMCPStreamKeepAlive keeps SSE response streams active well below typical
// 20s client/proxy first-byte deadlines so idle intermediaries do not stall calls.
const defaultMCPStreamKeepAlive = 10 * time.Second

func newStreamableMCPHandler(srv *sdkmcp.Server) http.Handler {
	return newStreamableMCPHandlerWithKeepAlive(srv, defaultMCPStreamKeepAlive)
}

func newStreamableMCPHandlerWithKeepAlive(srv *sdkmcp.Server, keepAlive time.Duration) http.Handler {
	return sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{
		Stateless: true,
		// Host allowlist enforcement is applied uniformly to all HTTP routes
		// (including loopback-only enforcement when allowed_hosts is empty)
		// by hostAllowlistMiddleware.
		DisableLocalhostProtection:   true,
		StreamKeepAlive:              keepAlive,
		PropagateRequestCancellation: true,
	})
}

type routeRegistrar func(pattern string, authCfg security.RouteAuthConfig, csrfProtected bool, handler http.Handler) error

// NewHTTPHandler mounts the stateless Streamable HTTP MCP handler behind the configured
// authentication middleware, along with OAuth 2.0 metadata/endpoints and an unauthenticated
// health check endpoint.
func NewHTTPHandler(deps Dependencies) (http.Handler, error) {
	//Why: NewHTTPHandler discards *ServerRuntime, so starting SideloadModules here would
	// leak background workers/sockets with no way to StopAccepting/CancelActive/Close them.
	if len(deps.SideloadModules) > 0 || (deps.Plan != nil && (hasEnabledCustomAPITools(deps.Plan.Config()) || hasEnabledMCPServers(deps.Plan.Config()))) {
		return nil, errors.New("NewHTTPHandler does not support SideloadModules; use NewHTTPRuntime to own module lifecycle")
	}
	rt, err := NewHTTPRuntime(deps)
	if err != nil {
		return nil, err
	}
	return rt.Handler, nil
}

// NewHTTPRuntime constructs the MCP HTTP mux through a single centralized registerRoute
// auth/CSRF pipeline, starts optional sideload modules with reverse-order rollback on
// partial startup failure, and returns the ServerRuntime owning lifecycle hooks.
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
	expectedOrigins, err := resolveExpectedCSRFOrigins(deps.Config)
	if err != nil {
		return nil, err
	}
	authMode := strings.ToLower(strings.TrimSpace(deps.Config.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	pipeline, err := security.NewRouteAuthPipeline(security.RouteAuthPipelineConfig{
		LocalDevBypass:  deps.Config.Auth.LocalDevBypass,
		Auth:            deps.Auth,
		OAuthServer:     deps.OAuthServer,
		AllowCFInBoth:   authMode == "both",
		ExpectedOrigins: expectedOrigins,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize route auth pipeline: %w", err)
	}

	srv, err := NewServer(deps)
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	protectedRoutes := make([]string, 0, 10)
	//Why: Every HTTP route in the server MUST be registered through registerRoute so
	// no endpoint can accidentally bypass Layer 1 auth provenance or fail-closed CSRF.
	registerRoute := func(pattern string, authCfg security.RouteAuthConfig, csrfProtected bool, handler http.Handler) error {
		if strings.TrimSpace(pattern) == "" {
			return errors.New("route pattern is required")
		}
		wrapped, wrapErr := pipeline.Wrap(authCfg, csrfProtected, handler)
		if wrapErr != nil {
			return fmt.Errorf("register route %q: %w", pattern, wrapErr)
		}
		mux.Handle(pattern, wrapped)
		if authCfg.Mode != security.AuthModeNone || csrfProtected {
			protectedRoutes = append(protectedRoutes, pattern)
		}
		return nil
	}

	if err := mountCoreHTTPRoutes(registerRoute, deps, authz, srv, authMode); err != nil {
		return nil, err
	}

	internalHandler, err := buildInternalHTTPHandler(deps, srv)
	if err != nil {
		return nil, err
	}

	modules, modBuildErr := buildAutoSideloadModules(deps, authz)
	if modBuildErr != nil {
		return nil, modBuildErr
	}
	startedMods, modErr := startSideloadModules(srv, mux, modules)
	if modErr != nil {
		return nil, modErr
	}

	healthPath := normalizeHealthPath(deps.Config.Server.HealthPath)
	rt := newServerRuntime(hostAllowlistMiddleware(deps.Config.Server.AllowedHosts, healthPath, mux), protectedRoutes, startedMods)
	rt.InternalHandler = internalHandler
	return rt, nil
}

func mountCoreHTTPRoutes(registerRoute routeRegistrar, deps Dependencies, authz *security.ClientAuthorizer, srv *sdkmcp.Server, authMode string) error {
	mcpPath := normalizeMCPPath(deps.Config.Server.MCPPath)
	healthPath := normalizeHealthPath(deps.Config.Server.HealthPath)
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	if err := registerIconRoutes(registerRoute); err != nil {
		return err
	}
	if err := registerRoute(healthPath, security.RouteAuthConfig{Mode: security.AuthModeNone}, false, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": ver,
		})
	})); err != nil {
		return err
	}

	if err := mountOAuthRoutes(registerRoute, deps, mcpPath, authMode); err != nil {
		return err
	}
	if err := mountPreviewRoutes(registerRoute, deps.Preview); err != nil {
		return err
	}

	if deps.Subagent != nil && deps.Config.Sideload.Subagent.ReviewHTTP.Enabled {
		reviewHandler, revErr := NewReviewHTTPHandler(deps)
		if revErr != nil {
			return revErr
		}
		reviewPath := strings.TrimSpace(deps.Config.Sideload.Subagent.ReviewHTTP.Path)
		if reviewPath == "" {
			reviewPath = "/v1/review"
		}
		if err := registerRoute(reviewPath, security.RouteAuthConfig{Mode: security.AuthModeReviewToken}, false, reviewHandler); err != nil {
			return err
		}
	}

	if err := registerTasksUIRoutes(registerRoute, deps, authz); err != nil {
		return err
	}

	mcpHandler := newStreamableMCPHandler(srv)
	return registerRoute(mcpPath, security.RouteAuthConfig{Mode: security.AuthModeGlobal}, true, mcpHandler)
}

func mountOAuthRoutes(registerRoute routeRegistrar, deps Dependencies, mcpPath, authMode string) error {
	if deps.Config.Auth.LocalDevBypass || (authMode != "oauth" && authMode != "both") {
		return nil
	}
	mcpNorm := strings.TrimRight(mcpPath, "/")
	if mcpNorm == "" {
		mcpNorm = "/"
	}
	publicCfg := security.RouteAuthConfig{Mode: security.AuthModeNone}
	prHandler := oauthProtectedResourceHandler(deps.Config.Auth.OAuth, mcpPath)
	if err := registerRoute("/.well-known/oauth-protected-resource", publicCfg, false, prHandler); err != nil {
		return err
	}
	//Why: Match validateServerEndpointPaths normalization so trailing slashes on mcp_path cannot diverge from reserved-route checks.
	if mcpNorm != "/" {
		if err := registerRoute("/.well-known/oauth-protected-resource"+mcpNorm, publicCfg, false, prHandler); err != nil {
			return err
		}
	}
	if deps.OAuthServer != nil {
		if err := registerRoute("/.well-known/oauth-authorization-server", publicCfg, false, deps.OAuthServer.AuthorizationServerMetadataHandler()); err != nil {
			return err
		}
		//Why: GET /oauth/authorize is safe (exempt in EvaluateCSRF), while POST /oauth/authorize
		// is a browser form submission that requires fail-closed Origin/Sec-Fetch-Site validation.
		if err := registerRoute("/oauth/authorize", publicCfg, true, deps.OAuthServer.AuthorizeHandler()); err != nil {
			return err
		}
		if err := registerRoute("/oauth/token", publicCfg, false, deps.OAuthServer.TokenHandler()); err != nil {
			return err
		}
	}
	return nil
}

func mountPreviewRoutes(registerRoute routeRegistrar, svc *preview.Service) error {
	if svc == nil {
		return nil
	}
	return svc.RegisterRoutes(func(spec preview.RouteSpec) error {
		switch spec.Exposure {
		case preview.RouteExposureSignedPublic, preview.RouteExposurePublicAsset:
			return registerRoute(spec.Pattern, security.RouteAuthConfig{Mode: security.AuthModeNone}, false, spec.Handler)
		case preview.RouteExposureAuthenticated:
			return registerRoute(spec.Pattern, security.RouteAuthConfig{Mode: security.AuthModeGlobal}, true, spec.Handler)
		default:
			return fmt.Errorf("preview route %q has unsupported exposure tier %d", spec.Pattern, spec.Exposure)
		}
	})
}

func resolveExpectedCSRFOrigins(cfg *config.Config) ([]string, error) {
	if cfg == nil {
		return nil, errors.New("config is required to resolve expected CSRF origins")
	}
	if raw := strings.TrimSpace(cfg.Auth.PublicOrigin); raw != "" {
		origin, err := netguard.StrictOrigin(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid auth.public_origin: %w", err)
		}
		return []string{origin}, nil
	}
	if raw := strings.TrimSpace(cfg.Auth.OAuth.PublicURL); raw != "" {
		normBase, err := netguard.ViewerBase(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid auth.oauth.public_url: %w", err)
		}
		u, err := url.Parse(normBase)
		if err != nil {
			return nil, fmt.Errorf("parse auth.oauth.public_url: %w", err)
		}
		origin, err := netguard.StrictOrigin(u.Scheme + "://" + u.Host)
		if err != nil {
			return nil, fmt.Errorf("invalid auth.oauth.public_url origin: %w", err)
		}
		return []string{origin}, nil
	}
	if cfg.Auth.LocalDevBypass {
		return security.LoopbackExpectedOrigins(cfg.Server.ListenAddr), nil
	}
	return nil, errors.New("auth.public_origin or auth.oauth.public_url is required for CSRF protection when auth.local_dev_bypass is false")
}

func normalizeMCPPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/mcp"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

func normalizeHealthPath(raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "/healthz"
	}
	return p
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
