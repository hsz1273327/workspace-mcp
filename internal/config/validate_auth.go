package config

import (
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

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
			if err := validateClientRBACConfig(c, fieldPrefix); err != nil {
				return err
			}
		}
		if err := validateSingleWriteClient(b.Clients); err != nil {
			return err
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
	// Scan raw (not trimmed) so leading/trailing spaces, whitespace-only optional values,
	// or CR/LF are all rejected consistently; only literal "" is unset for optional fields.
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
	// Permit plain http:// only for loopback callbacks (RFC 8252 native/local dev clients).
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

var validRBACToolNames = map[string]struct{}{
	"list_workspaces":      {},
	"devcontainer_control": {},
	"list_dir":             {},
	"read_file":            {},
	"apply_patch":          {},
	"read_media":           {},
	"shared_assets":        {},
	"create_preview_link":  {},
	"search_code":          {},
	"git_workflow":         {},
	"run_bash":             {},
	"run_python":           {},
	"forge_workflow":       {},
	"start_bg":             {},
	"bg_task":              {},
	"runtime_ops":          {},
	"review_code":          {},
	"dispatch_subagent":    {},
}

var readOnlyRBACToolNames = map[string]struct{}{
	"list_workspaces":     {},
	"list_dir":            {},
	"read_file":           {},
	"read_media":          {},
	"create_preview_link": {},
	"search_code":         {},
	"git_workflow":        {},
	"forge_workflow":      {},
	"shared_assets":       {},
	"bg_task":             {},
	"runtime_ops":         {},
	"review_code":         {},
}

func clientHasWriteCapability(c BuiltinOAuthClientConfig) bool {
	denied := make(map[string]struct{}, len(c.DeniedTools))
	for _, raw := range c.DeniedTools {
		if t := strings.TrimSpace(raw); t != "" {
			denied[t] = struct{}{}
		}
	}

	var allowed []string
	for _, raw := range c.AllowedTools {
		if t := strings.TrimSpace(raw); t != "" {
			allowed = append(allowed, t)
		}
	}

	role := strings.ToLower(strings.TrimSpace(c.Role))
	if len(allowed) > 0 {
		for _, t := range allowed {
			if _, isDenied := denied[t]; isDenied {
				continue
			}
			if _, isRO := readOnlyRBACToolNames[t]; !isRO {
				return true
			}
		}
		if c.AllowSharedSpaceWrite {
			if _, isDenied := denied["shared_assets"]; !isDenied {
				return true
			}
		}
		if c.AllowSubagentDispatch {
			if _, isDenied := denied["dispatch_subagent"]; !isDenied {
				return true
			}
		}
		return false
	}

	if role == "reviewer" {
		return false
	}

	// developer or omitted role: permits standard workspace/control-plane tools plus opted-in gated tools, minus denied.
	if c.AllowSharedSpaceWrite {
		if _, isDenied := denied["shared_assets"]; !isDenied {
			return true
		}
	}
	for t := range validRBACToolNames {
		if _, isDenied := denied[t]; isDenied {
			continue
		}
		if t == "review_code" && !c.AllowSubagentReview {
			continue
		}
		if t == "dispatch_subagent" && !c.AllowSubagentDispatch {
			continue
		}
		if _, isRO := readOnlyRBACToolNames[t]; !isRO {
			return true
		}
	}
	return false
}

func validateSingleWriteClient(clients map[string]BuiltinOAuthClientConfig) error {
	var writers []string
	for rawID, c := range clients {
		if clientHasWriteCapability(c) {
			writers = append(writers, strings.TrimSpace(rawID))
		}
	}
	if len(writers) > 1 {
		sort.Strings(writers)
		return fmt.Errorf("auth.oauth.builtin.clients permits at most one write-capable client per workspace-mcp instance (found %d: %s); assign role \"reviewer\" or read-only allowed_tools to additional clients", len(writers), strings.Join(writers, ", "))
	}
	return nil
}

func validateClientRBACConfig(c BuiltinOAuthClientConfig, fieldPrefix string) error {
	role := strings.ToLower(strings.TrimSpace(c.Role))
	switch role {
	case "", "reviewer", "developer":
	default:
		return fmt.Errorf("invalid %s.role %q (must be reviewer or developer)", fieldPrefix, c.Role)
	}
	if role == "reviewer" && c.AllowSharedSpaceWrite {
		return fmt.Errorf("%s cannot set allow_shared_space_write=true with role \"reviewer\"", fieldPrefix)
	}
	if role == "reviewer" && c.AllowSubagentDispatch {
		return fmt.Errorf("%s cannot set allow_subagent_dispatch=true with role \"reviewer\"", fieldPrefix)
	}
	if c.MaxBGWaitTimeout.Duration < 0 {
		return fmt.Errorf("%s.max_bg_wait_timeout cannot be negative", fieldPrefix)
	}

	allowedCount := 0
	for _, rawTool := range c.AllowedTools {
		t := strings.TrimSpace(rawTool)
		if t == "" {
			continue
		}
		if _, ok := validRBACToolNames[t]; !ok {
			return fmt.Errorf("unknown %s.allowed_tools entry %q", fieldPrefix, rawTool)
		}
		if t == "review_code" && !c.AllowSubagentReview {
			return fmt.Errorf("%s.allowed_tools entry %q requires allow_subagent_review=true", fieldPrefix, t)
		}
		if t == "dispatch_subagent" && !c.AllowSubagentDispatch {
			return fmt.Errorf("%s.allowed_tools entry %q requires allow_subagent_dispatch=true", fieldPrefix, t)
		}
		allowedCount++
	}
	if role != "" && allowedCount > 0 {
		return fmt.Errorf("%s cannot set both role (%q) and allowed_tools; use role with optional denied_tools, or allowed_tools alone", fieldPrefix, role)
	}

	for _, rawTool := range c.DeniedTools {
		t := strings.TrimSpace(rawTool)
		if t == "" {
			continue
		}
		if _, ok := validRBACToolNames[t]; !ok {
			return fmt.Errorf("unknown %s.denied_tools entry %q", fieldPrefix, rawTool)
		}
	}

	for _, rawProj := range c.AllowedProjects {
		if err := validateAllowedProjectEntry(rawProj); err != nil {
			return fmt.Errorf("invalid %s.allowed_projects entry %q: %w", fieldPrefix, rawProj, err)
		}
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
