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
	LocalDevBypass      bool
	TeamDomain          string
	Audience            string
	ClockSkew           time.Duration
	JWKSRefreshInterval time.Duration
	HTTPClient          *http.Client
	Now                 func() time.Time
}

// CFJWTVerifier verifies Cloudflare Access RS256 JWTs against the team JWKS endpoint.
type CFJWTVerifier struct {
	opts               AuthOptions
	certsURL           string
	issuer             string
	nowFunc            func() time.Time
	client             *http.Client
	mu                 sync.RWMutex
	keys               map[string]any
	fetchedAt          time.Time
	refreshMu          sync.Mutex
	lastRefreshAttempt time.Time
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

	issuer := strings.TrimRight(strings.TrimSpace(opts.TeamDomain), "/")
	if !opts.LocalDevBypass {
		if issuer == "" || strings.TrimSpace(opts.Audience) == "" {
			return nil, errors.New("team_domain and audience are required when local_dev_bypass is false")
		}
	}

	return &CFJWTVerifier{
		opts:     opts,
		certsURL: issuer + "/cdn-cgi/access/certs",
		issuer:   issuer,
		nowFunc:  nowFunc,
		client:   client,
		keys:     make(map[string]any),
	}, nil
}

// Middleware enforces Cloudflare Access JWT authentication on incoming HTTP requests.
func (v *CFJWTVerifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v.opts.LocalDevBypass {
			next.ServeHTTP(w, r)
			return
		}
		token := extractCFToken(r)
		if token == "" {
			writeUnauthorized(w, "", "missing Cloudflare Access JWT")
			return
		}
		if err := v.VerifyToken(r.Context(), token); err != nil {
			writeUnauthorized(w, "", "invalid Cloudflare Access JWT")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// VerifyToken validates Cloudflare Access JWT structure, RS256 signature via JWKS, iss, aud, exp, and nbf.
func (v *CFJWTVerifier) VerifyToken(ctx context.Context, rawToken string) error {
	_, err := verifyJWTWithCache(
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
	return err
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
