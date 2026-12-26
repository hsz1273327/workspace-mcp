package security

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// AuthOptions configures the Cloudflare Access JWT middleware.
type AuthOptions struct {
	LocalDevBypass              bool
	TeamDomain                  string
	Audience                    string
	ClockSkew                   time.Duration
	JWKSRefreshInterval         time.Duration
	AllowServiceTokenCSRFBypass bool
	AllowedServiceTokenIDs      []string
	HTTPClient                  *http.Client
	Now                         func() time.Time
}

// CFJWTVerifier verifies Cloudflare Access RS256 JWTs against the team JWKS endpoint.
type CFJWTVerifier struct {
	opts                        AuthOptions
	certsURL                    string
	issuer                      string
	allowServiceTokenCSRFBypass bool
	allowedServiceTokenIDs      map[string]struct{}
	nowFunc                     func() time.Time
	client                      *http.Client
	mu                          sync.RWMutex
	keys                        map[string]any
	fetchedAt                   time.Time
	refreshMu                   sync.Mutex
	lastRefreshAttempt          time.Time
}

// NewCFJWTVerifier constructs a Cloudflare Access JWT verifier.
func NewCFJWTVerifier(opts AuthOptions) (*CFJWTVerifier, error) {
	if opts.ClockSkew < 0 {
		opts.ClockSkew = 0
	}
	if opts.JWKSRefreshInterval <= 0 {
		opts.JWKSRefreshInterval = time.Hour
	}
	client := newNoRedirectAuthClient(opts.HTTPClient)
	nowFunc := opts.Now
	if nowFunc == nil {
		nowFunc = time.Now
	}

	allowedIDs := make(map[string]struct{}, len(opts.AllowedServiceTokenIDs))
	for _, raw := range opts.AllowedServiceTokenIDs {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			allowedIDs[trimmed] = struct{}{}
		}
	}
	if opts.AllowServiceTokenCSRFBypass && len(allowedIDs) == 0 {
		return nil, errors.New("allow_service_token_csrf_bypass requires non-empty allowed_service_token_ids")
	}

	issuer := strings.TrimRight(strings.TrimSpace(opts.TeamDomain), "/")
	if !opts.LocalDevBypass {
		if issuer == "" || strings.TrimSpace(opts.Audience) == "" {
			return nil, errors.New("team_domain and audience are required when local_dev_bypass is false")
		}
	}

	return &CFJWTVerifier{
		opts:                        opts,
		certsURL:                    issuer + "/cdn-cgi/access/certs",
		issuer:                      issuer,
		allowServiceTokenCSRFBypass: opts.AllowServiceTokenCSRFBypass,
		allowedServiceTokenIDs:      allowedIDs,
		nowFunc:                     nowFunc,
		client:                      client,
		keys:                        make(map[string]any),
	}, nil
}

// Middleware enforces Cloudflare Access JWT authentication on incoming HTTP requests.
func (v *CFJWTVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v.opts.LocalDevBypass {
			next.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), ProvenanceLocalDevBypass)))
			return
		}
		//Why: Enforce Branch 2 of the 4-branch auth matrix even in pure CF mode:
		// any Authorization header (malformed, duplicate, or unsupported Bearer) must
		// fail with 401 and never silently fall back to a CF cookie.
		if _, authPresent, _ := ParseBearerAuthorization(r); authPresent {
			writeUnauthorized(w, "", "Authorization header is not accepted in cloudflare_access mode")
			return
		}
		prov, err := v.VerifyRequest(r)
		if err != nil {
			writeUnauthorized(w, "", "invalid Cloudflare Access JWT")
			return
		}
		next.ServeHTTP(w, r.WithContext(WithProvenance(r.Context(), prov)))
	})
}

// VerifyRequest validates a Cloudflare Access JWT from r and classifies its Provenance.
// Cookie presence (CF_Authorization or dashboard session cookie) unconditionally yields
// ProvenanceBrowserSession so browser requests can never bypass CSRF via a co-present
// Cf-Access-Jwt-Assertion header.
func (v *CFJWTVerifier) VerifyRequest(r *http.Request) (Provenance, error) {
	if r == nil {
		return ProvenanceUnknown, errors.New("missing HTTP request")
	}
	headerVals := r.Header.Values(cfAccessHeader)
	if len(headerVals) > 1 {
		return ProvenanceUnknown, errors.New("duplicate Cf-Access-Jwt-Assertion header")
	}
	headerToken := ""
	if len(headerVals) == 1 {
		headerToken = strings.TrimSpace(headerVals[0])
	}
	cookieToken := ""
	if c, err := r.Cookie(cfAccessCookie); err == nil {
		cookieToken = strings.TrimSpace(c.Value)
	}
	token := headerToken
	if token == "" {
		token = cookieToken
	}
	if token == "" {
		return ProvenanceUnknown, errors.New("missing Cloudflare Access JWT")
	}
	claims, err := v.verifyTokenClaims(r.Context(), token)
	if err != nil {
		return ProvenanceUnknown, err
	}
	hasSessionCookie := hasAnyCookie(r, cfAccessCookie) || hasAnyCookie(r, dashboardSessionCookieName)
	if !hasSessionCookie && headerToken != "" && v.allowServiceTokenCSRFBypass && len(v.allowedServiceTokenIDs) > 0 {
		if cn := strings.TrimSpace(claims.CommonName); cn != "" {
			if _, allowed := v.allowedServiceTokenIDs[cn]; allowed {
				return ProvenanceEdgeServiceToken, nil
			}
		}
	}
	return ProvenanceBrowserSession, nil
}

// VerifyToken validates Cloudflare Access JWT structure, RS256 signature via JWKS, iss, aud, exp, and nbf.
func (v *CFJWTVerifier) VerifyToken(ctx context.Context, rawToken string) error {
	_, err := v.verifyTokenClaims(ctx, rawToken)
	return err
}

func (v *CFJWTVerifier) verifyTokenClaims(ctx context.Context, rawToken string) (*jwtClaims, error) {
	return verifyJWTWithCache(
		ctx,
		rawToken,
		v.issuer,
		v.opts.Audience,
		v.opts.ClockSkew,
		v.nowFunc,
		func(ctx context.Context, kid string) (any, error) {
			return v.getKey(ctx, kid)
		},
	)
}

func (v *CFJWTVerifier) getKey(ctx context.Context, kid string) (any, error) {
	v.mu.RLock()
	key, ok := v.keys[kid]
	hasFetched := !v.fetchedAt.IsZero()
	age := v.nowFunc().Sub(v.fetchedAt)
	v.mu.RUnlock()
	if ok && hasFetched && age < v.opts.JWKSRefreshInterval {
		return key, nil
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now := v.nowFunc()
	v.mu.RLock()
	key, ok = v.keys[kid]
	hasFetched = !v.fetchedAt.IsZero()
	age = now.Sub(v.fetchedAt)
	v.mu.RUnlock()
	if ok && hasFetched && age < v.opts.JWKSRefreshInterval {
		return key, nil
	}
	// Coalesce all JWKS refresh triggers (both unknown-kid misses and stale-cache retries)
	// within the cooldown window to prevent unauthenticated outbound JWKS amplification.
	if !v.lastRefreshAttempt.IsZero() && now.Sub(v.lastRefreshAttempt) < jwksRefreshCooldown(v.opts.JWKSRefreshInterval) {
		if ok {
			maxStale := 2 * v.opts.JWKSRefreshInterval
			if hasFetched && age <= maxStale {
				return key, nil
			}
			return nil, fmt.Errorf("jwks key %q is stale and refresh is in cooldown", kid)
		}
		return nil, fmt.Errorf("jwks key %q not found", kid)
	}
	v.lastRefreshAttempt = now

	if err := v.refreshJWKS(ctx); err != nil {
		// Allow brief stale-key fallback during transient JWKS outages, then fail closed.
		maxStale := 2 * v.opts.JWKSRefreshInterval
		if ok && hasFetched && age <= maxStale {
			return key, nil
		}
		return nil, err
	}

	v.mu.RLock()
	key, ok = v.keys[kid]
	v.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("jwks key %q not found", kid)
	}
	return key, nil
}

func (v *CFJWTVerifier) refreshJWKS(ctx context.Context) error {
	parsed, err := fetchJWKSKeys(ctx, v.client, v.certsURL)
	if err != nil {
		return err
	}
	v.mu.Lock()
	v.keys = parsed
	v.fetchedAt = v.nowFunc()
	v.mu.Unlock()
	return nil
}
