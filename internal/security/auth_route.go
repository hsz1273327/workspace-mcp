package security

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// RouteAuthPipelineConfig configures the centralized Layer 1 auth -> CSRF middleware pipeline.
type RouteAuthPipelineConfig struct {
	LocalDevBypass  bool
	Auth            HTTPMiddleware
	OAuthServer     *BuiltinOAuthServer
	AllowCFInBoth   bool
	ExpectedOrigins []string
}

// RouteAuthPipeline wraps HTTP route handlers with unified authentication provenance
// enforcement and optional fail-closed CSRF protection.
type RouteAuthPipeline struct {
	localDevBypass  bool
	auth            HTTPMiddleware
	oauthServer     *BuiltinOAuthServer
	allowCFInBoth   bool
	expectedOrigins []string
}

// NewRouteAuthPipeline constructs a validated RouteAuthPipeline.
func NewRouteAuthPipeline(cfg RouteAuthPipelineConfig) (*RouteAuthPipeline, error) {
	if !cfg.LocalDevBypass && cfg.Auth == nil {
		return nil, errors.New("auth verifier is required when local_dev_bypass is false")
	}
	if !cfg.LocalDevBypass && len(cfg.ExpectedOrigins) == 0 {
		return nil, errors.New("expected CSRF origins are required when local_dev_bypass is false")
	}
	return &RouteAuthPipeline{
		localDevBypass:  cfg.LocalDevBypass,
		auth:            cfg.Auth,
		oauthServer:     cfg.OAuthServer,
		allowCFInBoth:   cfg.AllowCFInBoth,
		expectedOrigins: append([]string(nil), cfg.ExpectedOrigins...),
	}, nil
}

// Wrap enforces auth -> CSRF (when csrfProtected) -> next for a single route.
func (p *RouteAuthPipeline) Wrap(cfg RouteAuthConfig, csrfProtected bool, next http.Handler) (http.Handler, error) {
	if !cfg.Mode.Valid() {
		return nil, fmt.Errorf("invalid route auth mode: %s", cfg.Mode.String())
	}
	if next == nil {
		return nil, errors.New("route handler is required")
	}

	target := next
	if csrfProtected {
		target = CSRFGuardMiddleware(cfg.Mode, p.expectedOrigins)(next)
	}

	switch cfg.Mode {
	case AuthModeNone:
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			target.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), ProvenanceNone)))
		}), nil
	case AuthModeReviewToken:
		return target, nil
	case AuthModeGlobal:
		return p.wrapGlobal(target), nil
	case AuthModeDashboard:
		return p.wrapDashboard(cfg, target), nil
	default:
		return nil, fmt.Errorf("unsupported route auth mode: %s", cfg.Mode.String())
	}
}

func (p *RouteAuthPipeline) wrapGlobal(next http.Handler) http.Handler {
	if p.localDevBypass {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), ProvenanceLocalDevBypass)))
		})
	}
	return p.auth.Middleware(next)
}

func (p *RouteAuthPipeline) wrapDashboard(cfg RouteAuthConfig, next http.Handler) http.Handler {
	if p.localDevBypass {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), ProvenanceLocalDevBypass)))
		})
	}
	if p.oauthServer == nil {
		return p.auth.Middleware(next)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Branch 1 & 2: Single Authorization header parser takes strict priority.
		// Invalid, malformed, or duplicate Authorization headers return 401 immediately
		// without ever falling back to dashboard or CF cookies.
		_, authPresent, authValid := ParseBearerAuthorization(r)
		if authPresent {
			if !authValid {
				writeUnauthorized(w, p.oauthServer.ResourceMetadataURL(), "invalid Authorization header")
				return
			}
			p.auth.Middleware(next).ServeHTTP(w, r)
			return
		}

		// Branch 3a: Built-in dashboard session cookie takes strict priority over CF.
		//Why: An invalid, expired, or revoked built-in session cookie must fail with 401
		// and never silently fall back to a Cloudflare Access cookie/header.
		if hasAnyCookie(r, dashboardSessionCookieName) {
			cid, ok := p.oauthServer.VerifyDashboardSessionCookie(r)
			if !ok {
				writeUnauthorized(w, "", "invalid or expired dashboard session")
				return
			}
			ctx := WithProvenance(WithOAuthClientID(r.Context(), cid), ProvenanceBrowserSession)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		// Branch 3b: In auth.mode=both, accept Cloudflare Access credentials when no
		// built-in session cookie or Authorization header is present.
		if p.allowCFInBoth && hasCFCredential(r) && p.auth != nil {
			if cfg.UnauthRedirectTo == "" {
				p.auth.Middleware(next).ServeHTTP(w, r)
				return
			}
			authenticated := false
			p.auth.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r2 *http.Request) {
				authenticated = true
				next.ServeHTTP(w, r2)
			})).ServeHTTP(newDiscardResponseWriter(), r)
			if authenticated {
				return
			}
			http.Redirect(w, r, cfg.UnauthRedirectTo, http.StatusSeeOther)
			return
		}

		// Branch 4: Unauthenticated request.
		if cfg.UnauthRedirectTo != "" {
			http.Redirect(w, r, cfg.UnauthRedirectTo, http.StatusSeeOther)
			return
		}
		writeUnauthorized(w, "", "authentication required")
	})
}

func hasCFCredential(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, v := range r.Header.Values(cfAccessHeader) {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return hasAnyCookie(r, cfAccessCookie)
}

func hasAnyCookie(r *http.Request, name string) bool {
	if r == nil {
		return false
	}
	for _, c := range r.Cookies() {
		if c.Name == name {
			return true
		}
	}
	return false
}

type discardResponseWriter struct{ header http.Header }

func newDiscardResponseWriter() *discardResponseWriter {
	return &discardResponseWriter{header: make(http.Header)}
}
func (d *discardResponseWriter) Header() http.Header         { return d.header }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d *discardResponseWriter) WriteHeader(_ int)           {}
