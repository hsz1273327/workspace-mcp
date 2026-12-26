package security

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

// AuthMode declares the authentication boundary for an HTTP route.
// Zero value (AuthModeUnknown) is invalid and rejected fail-closed at startup.
type AuthMode int

const (
	AuthModeUnknown     AuthMode = 0
	AuthModeNone        AuthMode = 1
	AuthModeGlobal      AuthMode = 2
	AuthModeDashboard   AuthMode = 3
	AuthModeReviewToken AuthMode = 4
)

// Valid reports whether m is a recognized non-zero AuthMode.
func (m AuthMode) Valid() bool {
	return m >= AuthModeNone && m <= AuthModeReviewToken
}

// String returns a stable human-readable name for m.
func (m AuthMode) String() string {
	switch m {
	case AuthModeNone:
		return "none"
	case AuthModeGlobal:
		return "global"
	case AuthModeDashboard:
		return "dashboard"
	case AuthModeReviewToken:
		return "review_token"
	default:
		return "unknown"
	}
}

// Provenance records how an incoming HTTP request was authenticated so the
// CSRF guard can distinguish browser-cookie sessions from non-cookie credentials.
// Zero value (ProvenanceUnknown) is treated fail-closed as requiring CSRF checks.
type Provenance int

const (
	ProvenanceUnknown          Provenance = 0
	ProvenanceNone             Provenance = 1
	ProvenanceBearer           Provenance = 2
	ProvenanceEdgeServiceToken Provenance = 3
	ProvenanceBrowserSession   Provenance = 4
	ProvenanceLocalDevBypass   Provenance = 5
)

// String returns a stable human-readable name for p.
func (p Provenance) String() string {
	switch p {
	case ProvenanceNone:
		return "none"
	case ProvenanceBearer:
		return "bearer"
	case ProvenanceEdgeServiceToken:
		return "edge_service_token"
	case ProvenanceBrowserSession:
		return "browser_session"
	case ProvenanceLocalDevBypass:
		return "local_dev_bypass"
	default:
		return "unknown"
	}
}

type provenanceContextKey struct{}

// WithProvenance attaches the authenticated credential provenance to ctx.
func WithProvenance(ctx context.Context, prov Provenance) context.Context {
	return context.WithValue(ctx, provenanceContextKey{}, prov)
}

// ProvenanceFromContext returns the credential provenance attached to ctx and
// whether a provenance value was explicitly recorded.
func ProvenanceFromContext(ctx context.Context) (Provenance, bool) {
	if ctx == nil {
		return ProvenanceUnknown, false
	}
	prov, ok := ctx.Value(provenanceContextKey{}).(Provenance)
	return prov, ok
}

// RouteAuthConfig defines the per-route authentication mode and optional
// unauthenticated redirect target (used for HTML dashboard pages).
type RouteAuthConfig struct {
	Mode             AuthMode
	UnauthRedirectTo string
}

// ParseBearerAuthorization is the single shared Authorization header parser across
// all HTTP authentication paths. It returns (token, present, valid):
//   - absent header: ("", false, false)
//   - duplicate, empty, non-Bearer, or malformed header: ("", true, false)
//   - single well-formed "Bearer <token>": (token, true, true)
//
// Why: Sharing one strict parser guarantees malformed or duplicate Authorization
// headers always fail with 401 and can never silently fall back to cookies.
func ParseBearerAuthorization(r *http.Request) (token string, present bool, valid bool) {
	if r == nil {
		return "", false, false
	}
	vals := r.Header.Values("Authorization")
	if len(vals) == 0 {
		return "", false, false
	}
	if len(vals) > 1 {
		return "", true, false
	}
	raw := strings.TrimSpace(vals[0])
	if len(raw) <= len(bearerPrefix) || !strings.EqualFold(raw[:len(bearerPrefix)], bearerPrefix) {
		return "", true, false
	}
	tok := strings.TrimSpace(raw[len(bearerPrefix):])
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", true, false
	}
	return tok, true, true
}

// CSRFRequired is a pure table-driven fail-closed predicate reporting whether a
// state-changing request on a CSRF-protected route unconditionally requires
// Origin/Sec-Fetch-Site validation.
//
// Why: Missing or zero-value provenance/mode unconditionally returns true so
// misconfigured middleware or custom stubs can never bypass CSRF protection.
func CSRFRequired(mode AuthMode, prov Provenance, present bool) bool {
	if !present || prov == ProvenanceUnknown || !mode.Valid() {
		return true
	}
	switch prov {
	case ProvenanceBearer, ProvenanceEdgeServiceToken, ProvenanceLocalDevBypass:
		return false
	case ProvenanceBrowserSession, ProvenanceNone:
		return true
	default:
		return true
	}
}

// CSRFInput contains all inputs to the pure EvaluateCSRF truth table.
type CSRFInput struct {
	Method              string
	AuthMode            AuthMode
	Provenance          Provenance
	ProvenancePresent   bool
	OriginHeaders       []string
	SecFetchSiteHeaders []string
	ExpectedOrigins     []string
}

// CSRFResult describes the decision returned by EvaluateCSRF.
type CSRFResult struct {
	Allowed    bool
	StatusCode int
	Reason     string
}

// EvaluateCSRF implements the fail-closed CSRF truth table for csrfProtected routes:
//   - TRACE -> 405 Method Not Allowed
//   - GET / HEAD / OPTIONS -> Allowed
//   - Valid AuthMode + ProvenanceBearer / ProvenanceEdgeServiceToken -> Allowed
//   - Valid AuthMode + ProvenanceLocalDevBypass -> Allowed only when both Origin and
//     Sec-Fetch-Site are absent; if either header is sent, strict header validation runs
//   - All other cases (BrowserSession, None, Unknown, or missing provenance) ->
//     reject duplicate headers or both-absent (403); when present, Origin must exactly
//     match ExpectedOrigins and Sec-Fetch-Site must equal "same-origin" (both must hold
//     when both headers are present).
func EvaluateCSRF(in CSRFInput) CSRFResult {
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == http.MethodTrace {
		return CSRFResult{
			Allowed:    false,
			StatusCode: http.StatusMethodNotAllowed,
			Reason:     "TRACE method is not allowed",
		}
	}
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return CSRFResult{Allowed: true}
	}

	if !CSRFRequired(in.AuthMode, in.Provenance, in.ProvenancePresent) {
		if in.Provenance == ProvenanceLocalDevBypass {
			//Why: Loopback CLI/curl requests omit browser fetch metadata, whereas browser
			// pages (including cross-site pages attacking localhost) send Origin and/or
			// Sec-Fetch-Site and must still pass strict same-origin validation.
			if len(in.OriginHeaders) == 0 && len(in.SecFetchSiteHeaders) == 0 {
				return CSRFResult{Allowed: true}
			}
		} else {
			return CSRFResult{Allowed: true}
		}
	}

	if len(in.OriginHeaders) > 1 {
		return CSRFResult{Allowed: false, StatusCode: http.StatusForbidden, Reason: "duplicate Origin header"}
	}
	if len(in.SecFetchSiteHeaders) > 1 {
		return CSRFResult{Allowed: false, StatusCode: http.StatusForbidden, Reason: "duplicate Sec-Fetch-Site header"}
	}
	if len(in.OriginHeaders) == 0 && len(in.SecFetchSiteHeaders) == 0 {
		return CSRFResult{Allowed: false, StatusCode: http.StatusForbidden, Reason: "missing Origin and Sec-Fetch-Site headers"}
	}
	if len(in.OriginHeaders) == 1 {
		origin := strings.TrimSpace(in.OriginHeaders[0])
		if origin == "" || !originMatchesExpected(origin, in.ExpectedOrigins) {
			return CSRFResult{Allowed: false, StatusCode: http.StatusForbidden, Reason: "Origin header does not match expected origin"}
		}
	}
	if len(in.SecFetchSiteHeaders) == 1 {
		if strings.TrimSpace(in.SecFetchSiteHeaders[0]) != "same-origin" {
			return CSRFResult{Allowed: false, StatusCode: http.StatusForbidden, Reason: "Sec-Fetch-Site header must be same-origin"}
		}
	}
	return CSRFResult{Allowed: true}
}

func originMatchesExpected(origin string, expected []string) bool {
	for _, exp := range expected {
		if exp != "" && origin == exp {
			return true
		}
	}
	return false
}

// CSRFGuardMiddleware returns middleware enforcing EvaluateCSRF on a csrfProtected route.
func CSRFGuardMiddleware(mode AuthMode, expectedOrigins []string) func(http.Handler) http.Handler {
	allowed := append([]string(nil), expectedOrigins...)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			prov, present := ProvenanceFromContext(r.Context())
			res := EvaluateCSRF(CSRFInput{
				Method:              r.Method,
				AuthMode:            mode,
				Provenance:          prov,
				ProvenancePresent:   present,
				OriginHeaders:       r.Header.Values("Origin"),
				SecFetchSiteHeaders: r.Header.Values("Sec-Fetch-Site"),
				ExpectedOrigins:     allowed,
			})
			if !res.Allowed {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(res.StatusCode)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": res.Reason})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// LoopbackExpectedOrigins returns the same-port loopback origin set for local_dev_bypass
// deployments that do not configure an explicit auth.public_origin.
func LoopbackExpectedOrigins(listenAddr string) []string {
	port := "8080"
	if _, p, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil && strings.TrimSpace(p) != "" {
		port = strings.TrimSpace(p)
	}
	if port == "80" {
		return []string{"http://localhost", "http://127.0.0.1", "http://[::1]"}
	}
	return []string{
		"http://localhost:" + port,
		"http://127.0.0.1:" + port,
		"http://[::1]:" + port,
	}
}
