package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
)

func validateCloudflareAccessConfig(cf CloudflareAccessConfig) error {
	domain := strings.TrimSpace(cf.TeamDomain)
	aud := strings.TrimSpace(cf.Audience)
	//Why: Use netguard.StrictOrigin so malformed trust-anchor origins (hostless :443,
	// empty/out-of-range ports, wildcards, or percent-encoded host delimiters) fail closed
	// at startup instead of reaching JWT issuer / JWKS URL construction.
	normOrigin, err := netguard.StrictOrigin(domain)
	if err != nil || !strings.HasPrefix(normOrigin, "https://") {
		if err != nil {
			return fmt.Errorf("invalid auth.cloudflare_access.team_domain when cloudflare_access auth is enabled: %w", err)
		}
		return errors.New("auth.cloudflare_access.team_domain must be a bare https:// origin without userinfo, path, query, or fragment")
	}
	//Why: NewCFJWTVerifier compares JWT iss verbatim against TeamDomain, so reject
	// non-canonical forms (uppercase host, explicit :443, trailing dot/whitespace) at startup.
	if cf.TeamDomain != normOrigin {
		return fmt.Errorf("auth.cloudflare_access.team_domain %q must be canonical bare https:// origin %q", cf.TeamDomain, normOrigin)
	}
	if aud == "" {
		return errors.New("auth.cloudflare_access.audience is required when cloudflare_access auth is enabled")
	}
	if err := validateSingleLineNoNull(cf.Audience, "auth.cloudflare_access.audience"); err != nil {
		return err
	}
	for i := 0; i < len(aud); i++ {
		if aud[i] < 0x20 || aud[i] == 0x7f {
			return errors.New("auth.cloudflare_access.audience contains invalid control characters")
		}
	}
	return nil
}

func validateCloudflareServiceTokenConfig(cf CloudflareAccessConfig) error {
	validCount := 0
	for _, rawID := range cf.AllowedServiceTokenIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			return errors.New("auth.cloudflare_access.allowed_service_token_ids entries cannot be empty")
		}
		if err := validateSingleLineNoNull(rawID, "auth.cloudflare_access.allowed_service_token_ids"); err != nil {
			return err
		}
		for i := 0; i < len(rawID); i++ {
			if rawID[i] <= 0x20 || rawID[i] == 0x7f {
				return fmt.Errorf("auth.cloudflare_access.allowed_service_token_ids entry %q contains invalid whitespace or control characters", rawID)
			}
		}
		validCount++
	}
	//Why: Service-token CSRF bypass must never fail open with an implicit wildcard; require
	// an explicit non-empty allowlist of service token common_names when enabled.
	if cf.AllowServiceTokenCSRFBypass && validCount == 0 {
		return errors.New("auth.cloudflare_access.allowed_service_token_ids must be non-empty when allow_service_token_csrf_bypass is true")
	}
	return nil
}

func validateOAuthConfig(o OAuthConfig, workspaceRoot string) error {
	if err := validateHTTPSURL(o.PublicURL, "auth.oauth.public_url"); err != nil {
		return err
	}

	provider := strings.ToLower(strings.TrimSpace(o.Provider))
	if provider == "" {
		provider = "builtin"
	}

	switch provider {
	case "builtin":
		return validateBuiltinOAuthConfig(o.Builtin, workspaceRoot)
	case "external":
		return validateExternalOAuthConfig(o)
	default:
		return fmt.Errorf("invalid auth.oauth.provider %q (must be builtin or external)", o.Provider)
	}
}

func validateBuiltinOAuthConfig(b BuiltinOAuthConfig, workspaceRoot string) error {
	if err := validateEnvVarName(b.AdminPasswordEnv, "auth.oauth.builtin.admin_password_env", true); err != nil {
		return err
	}
	if err := validateEnvVarName(b.SigningSecretEnv, "auth.oauth.builtin.signing_secret_env", false); err != nil {
		return err
	}
	if stateFile := strings.TrimSpace(b.StateFile); stateFile != "" {
		if !filepath.IsAbs(stateFile) {
			return fmt.Errorf("auth.oauth.builtin.state_file (%q) must be an absolute path", b.StateFile)
		}
		//Why: Keep OAuth state_file disjoint from workspace.root so repository-controlled
		// files or symlinks cannot plant forged refresh token hashes.
		if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(stateFile, workspaceRoot) {
			return fmt.Errorf("auth.oauth.builtin.state_file (%q) must not overlap workspace.root (%q)", b.StateFile, workspaceRoot)
		}
	}

	globalRedirects, err := validateRedirectAllowlists(b.AllowedRedirectURIs, b.AllowedRedirectURIPrefixes, "auth.oauth.builtin")
	if err != nil {
		return err
	}

	if len(b.Clients) > 0 {
		for rawID, c := range b.Clients {
			clientID := strings.TrimSpace(rawID)
			//Why: Reject leading/trailing whitespace in map keys because main.go registers raw keys
			// while RBAC/OAuth lookups normalize trimmed IDs, which would silently fail closed.
			if clientID == "" || clientID != rawID || strings.ContainsAny(clientID, " \t\r\n") {
				return fmt.Errorf("invalid auth.oauth.builtin.clients key %q (must be a non-empty identifier without whitespace)", rawID)
			}
			fieldPrefix := fmt.Sprintf("auth.oauth.builtin.clients[%q]", clientID)
			if err := validateEnvVarName(c.ClientSecretEnv, fieldPrefix+".client_secret_env", false); err != nil {
				return err
			}
			clientRedirects, err := validateRedirectAllowlists(c.AllowedRedirectURIs, c.AllowedRedirectURIPrefixes, fieldPrefix)
			if err != nil {
				return err
			}
			if clientRedirects == 0 && globalRedirects == 0 {
				return fmt.Errorf("%s requires at least one redirect URI or prefix (either on the client or at auth.oauth.builtin level)", fieldPrefix)
			}
			if err := validateClientStructuralConfig(c, fieldPrefix); err != nil {
				return err
			}
		}
	} else {
		clientID := strings.TrimSpace(b.ClientID)
		if clientID == "" || strings.ContainsAny(clientID, " \t\r\n") {
			return errors.New("auth.oauth.builtin.client_id must be a non-empty identifier without whitespace")
		}
		if err := validateEnvVarName(b.ClientSecretEnv, "auth.oauth.builtin.client_secret_env", false); err != nil {
			return err
		}
		if globalRedirects == 0 {
			return errors.New("auth.oauth.builtin requires at least one entry in allowed_redirect_uris or allowed_redirect_uri_prefixes")
		}
	}

	if b.AccessTokenTTL.Duration <= 0 || b.AccessTokenTTL.Duration > 24*time.Hour {
		return errors.New("auth.oauth.builtin.access_token_ttl must be between 1ns and 24h")
	}
	if b.RefreshTokenTTL.Duration <= 0 || b.RefreshTokenTTL.Duration > 365*24*time.Hour {
		return errors.New("auth.oauth.builtin.refresh_token_ttl must be between 1ns and 8760h")
	}
	if b.RefreshTokenTTL.Duration < b.AccessTokenTTL.Duration {
		return errors.New("auth.oauth.builtin.refresh_token_ttl cannot be shorter than access_token_ttl")
	}
	return nil
}

// validateClientStructuralConfig enforces Stage A structural invariants only.
// RBAC semantic checks (role, allowed_tools, sideload_allowed_tools, denied_tools,
// and the single-write-client invariant) are owned exclusively by Stage B
// (internal/security.NewAuthorizerFromPolicyView).
func validateClientStructuralConfig(c BuiltinOAuthClientConfig, fieldPrefix string) error {
	if c.MaxBGWaitTimeout.Duration < 0 {
		return fmt.Errorf("%s.max_bg_wait_timeout cannot be negative", fieldPrefix)
	}
	if err := c.AllowedTools.Validate(); err != nil {
		return fmt.Errorf("invalid %s.allowed_tools: %w", fieldPrefix, err)
	}
	if err := c.SideloadAllowedTools.Validate(); err != nil {
		return fmt.Errorf("invalid %s.sideload_allowed_tools: %w", fieldPrefix, err)
	}
	if err := c.AllowedProjects.Validate(); err != nil {
		return fmt.Errorf("invalid %s.allowed_projects: %w", fieldPrefix, err)
	}
	for _, rawProj := range c.AllowedProjects.Items() {
		if err := validateAllowedProjectEntry(rawProj); err != nil {
			return fmt.Errorf("invalid %s.allowed_projects entry %q: %w", fieldPrefix, rawProj, err)
		}
	}
	return nil
}

func validateRedirectAllowlists(uris, prefixes []string, fieldPrefix string) (int, error) {
	valid := 0
	for _, uri := range uris {
		if strings.TrimSpace(uri) == "" {
			continue
		}
		if err := validateRedirectURI(uri); err != nil {
			return 0, fmt.Errorf("invalid %s.allowed_redirect_uris entry %q: %w", fieldPrefix, uri, err)
		}
		valid++
	}
	for _, prefix := range prefixes {
		if strings.TrimSpace(prefix) == "" {
			continue
		}
		if err := validateRedirectURIPrefix(prefix); err != nil {
			return 0, fmt.Errorf("invalid %s.allowed_redirect_uri_prefixes entry %q: %w", fieldPrefix, prefix, err)
		}
		valid++
	}
	return valid, nil
}

func validateExternalOAuthConfig(o OAuthConfig) error {
	if err := validateHTTPSURL(o.Issuer, "auth.oauth.issuer"); err != nil {
		return err
	}
	if strings.TrimSpace(o.JWKSURL) != "" {
		if err := validateHTTPSURL(o.JWKSURL, "auth.oauth.jwks_url"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.UserInfoURL) != "" {
		if err := validateHTTPSURL(o.UserInfoURL, "auth.oauth.userinfo_url"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(o.TokenInfoURL) != "" {
		if err := validateHTTPSURL(o.TokenInfoURL, "auth.oauth.tokeninfo_url"); err != nil {
			return err
		}
	}
	switch strings.ToLower(strings.TrimSpace(o.OpaqueTokenMode)) {
	case "", "auto", "userinfo", "off":
	default:
		return fmt.Errorf("invalid auth.oauth.opaque_token_mode %q (must be auto, userinfo, or off)", o.OpaqueTokenMode)
	}
	if o.OpaqueCacheTTL.Duration < 0 || o.OpaqueCacheTTL.Duration > 5*time.Minute {
		return errors.New("auth.oauth.opaque_cache_ttl must be between 0s and 5m")
	}
	if strings.TrimSpace(o.Audience) == "" {
		return errors.New("auth.oauth.audience is required when external oauth auth is enabled")
	}
	hasSubject := false
	for _, s := range o.AllowedSubjects {
		if strings.TrimSpace(s) != "" {
			hasSubject = true
			break
		}
	}
	hasEmail := false
	for _, e := range o.AllowedEmails {
		if strings.TrimSpace(e) != "" {
			hasEmail = true
			break
		}
	}
	if !hasSubject && !hasEmail {
		return errors.New("auth.oauth requires at least one entry in allowed_emails or allowed_subjects to prevent unauthorized access")
	}
	return nil
}

func validateEnvVarName(raw, field string, required bool) error {
	if raw == "" {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if strings.TrimSpace(raw) == "" && required {
		return fmt.Errorf("%s is required", field)
	}
	//Why: Reject '=' and all ASCII control/whitespace bytes (including NUL) so YAML/JSON
	// configs cannot smuggle non-printable bytes into environment variable lookups.
	for i := 0; i < len(raw); i++ {
		if c := raw[i]; c <= 0x20 || c == 0x7f || c == '=' {
			return fmt.Errorf("%s must be a valid environment variable name (do not put raw secrets in config)", field)
		}
	}
	return nil
}

func validateRedirectURI(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("redirect URI cannot be empty")
	}
	if strings.Contains(trimmed, "*") {
		return errors.New("wildcard redirect URIs are forbidden; specify exact URIs")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return errors.New("contains invalid characters")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || strings.TrimSpace(u.Host) == "" {
		return errors.New("must be a valid absolute URI")
	}
	if u.User != nil {
		return errors.New("must not contain embedded userinfo credentials")
	}
	if u.Fragment != "" {
		return errors.New("must not contain URL fragments")
	}
	if strings.EqualFold(u.Scheme, "https") {
		return nil
	}
	if strings.EqualFold(u.Scheme, "http") && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return errors.New("must use https:// (or http:// on loopback only)")
}

func validateRedirectURIPrefix(raw string) error {
	if err := validateRedirectURI(raw); err != nil {
		return err
	}
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return errors.New("must be a valid absolute URI prefix")
	}
	if u.RawQuery != "" {
		return errors.New("prefix must not contain query parameters")
	}
	if !strings.HasPrefix(u.Path, "/") || !strings.HasSuffix(u.Path, "/") || u.Path == "/" {
		return errors.New("prefix must include a non-root path ending with '/' (e.g. https://host/r/)")
	}
	if strings.Contains(u.Path, "//") || strings.Contains(u.Path, "..") {
		return errors.New("prefix path must not contain '..' or '//'")
	}
	return nil
}

func validateHTTPSURL(raw, field string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s is required when oauth auth is enabled", field)
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c <= 0x20 || c == 0x7f || c == '"' || c == '\\' {
			return fmt.Errorf("%s contains invalid characters", field)
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%s must be a valid https:// URL", field)
	}
	if u.User != nil {
		return fmt.Errorf("%s must not contain embedded credentials", field)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%s must not contain query parameters or fragments", field)
	}
	return nil
}

func validateAllowedProjectEntry(entry string) error {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return errors.New("contains null byte")
	}
	slashed := strings.Trim(filepath.ToSlash(trimmed), "/")
	if slashed == "" || slashed == "." {
		return errors.New("cannot allow bare workspace root")
	}
	segs := strings.Split(slashed, "/")
	if len(segs) > 3 {
		return errors.New("cannot exceed 3 segments (<host>/<owner>/<repo>)")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("contains invalid path segment")
		}
	}
	return nil
}
