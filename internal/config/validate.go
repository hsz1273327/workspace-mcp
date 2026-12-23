package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Validate enforces configuration completeness and security invariants.
func (c *Config) Validate() error {
	host, err := validateServerConfig(c.Server)
	if err != nil {
		return err
	}
	if err := validateAuthConfig(c.Auth, host, c.Workspace.Root); err != nil {
		return err
	}
	if err := validateWorkspaceConfig(c.Workspace); err != nil {
		return err
	}
	if err := validateAssetsConfig(c.Assets, c.Workspace.Root); err != nil {
		return err
	}
	if err := validatePreviewConfig(c.Preview, c.Auth.OAuth.PublicURL, c.Auth.LocalDevBypass); err != nil {
		return err
	}
	if err := validateRuntimeConfig(c.Runtime); err != nil {
		return err
	}
	if err := validateExecutionConfig(c.Execution, c.Server); err != nil {
		return err
	}
	if err := validateCredentialsConfig(c.Credentials, c.Workspace.Root); err != nil {
		return err
	}
	if err := validateSubagentConfig(c.Subagent, c.Server, c.Workspace.Root); err != nil {
		return err
	}
	if err := validateLoggingConfig(c.Logging, c.Workspace.Root); err != nil {
		return err
	}
	if err := validateNotificationFilter(c.Notifications); err != nil {
		return err
	}
	if err := validateEmailNotification(c.Notifications.Email); err != nil {
		return err
	}
	if err := validateWebhookNotification(c.Notifications.Webhook); err != nil {
		return err
	}
	return nil
}

func validateServerConfig(srv ServerConfig) (string, error) {
	host, _, err := net.SplitHostPort(srv.ListenAddr)
	if err != nil {
		return "", fmt.Errorf("invalid server.listen_addr %q: %w", srv.ListenAddr, err)
	}

	for _, rawProxy := range srv.TrustedProxies {
		entry := strings.TrimSpace(rawProxy)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, err := netip.ParsePrefix(entry); err != nil {
				return "", fmt.Errorf("invalid server.trusted_proxies CIDR %q: %w", entry, err)
			}
		} else if _, err := netip.ParseAddr(entry); err != nil {
			return "", fmt.Errorf("invalid server.trusted_proxies IP %q: %w", entry, err)
		}
	}
	if hdr := strings.TrimSpace(srv.ClientIPHeader); hdr != "" && strings.ContainsAny(hdr, "\r\n \t") {
		return "", fmt.Errorf("invalid server.client_ip_header %q", srv.ClientIPHeader)
	}
	for _, allowedHost := range srv.AllowedHosts {
		if err := validateAllowedHost(allowedHost); err != nil {
			return "", fmt.Errorf("invalid server.allowed_hosts entry %q: %w", allowedHost, err)
		}
	}
	return host, nil
}

func validateAuthConfig(auth AuthConfig, listenHost, workspaceRoot string) error {
	authMode := strings.ToLower(strings.TrimSpace(auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	switch authMode {
	case "cloudflare_access", "oauth", "both":
	default:
		return fmt.Errorf("invalid auth.mode %q (must be oauth, cloudflare_access, or both)", auth.Mode)
	}

	if auth.LocalDevBypass {
		if !isLoopbackHost(listenHost) {
			return fmt.Errorf("auth.local_dev_bypass=true is only permitted on loopback listen_addr, got host %q", listenHost)
		}
		return nil
	}
	// Per-client RBAC policies under auth.oauth.builtin.clients are keyed by the
	// built-in OAuth client_id, which only the builtin provider propagates. Cloudflare
	// Access JWTs and external OAuth tokens have no built-in client_id, so RBAC would
	// silently fail open; reject that ambiguous configuration outright.
	oauthProvider := strings.ToLower(strings.TrimSpace(auth.OAuth.Provider))
	if oauthProvider == "" {
		oauthProvider = "builtin"
	}
	if len(auth.OAuth.Builtin.Clients) > 0 && (authMode != "oauth" || oauthProvider != "builtin") {
		return fmt.Errorf("auth.oauth.builtin.clients requires auth.mode=oauth and auth.oauth.provider=builtin (got mode=%q provider=%q); per-client RBAC is keyed by built-in client_id and cannot be enforced for Cloudflare Access or external OAuth tokens", authMode, oauthProvider)
	}
	if authMode == "cloudflare_access" || authMode == "both" {
		domain := strings.TrimSpace(auth.CloudflareAccess.TeamDomain)
		aud := strings.TrimSpace(auth.CloudflareAccess.Audience)
		if err := validateHTTPSURL(domain, "auth.cloudflare_access.team_domain"); err != nil {
			return fmt.Errorf("invalid auth.cloudflare_access.team_domain when cloudflare_access auth is enabled: %w", err)
		}
		parsedDomain, _ := url.Parse(domain)
		if parsedDomain == nil || parsedDomain.User != nil || parsedDomain.ForceQuery || parsedDomain.RawQuery != "" || parsedDomain.Fragment != "" || strings.ContainsAny(domain, "?#") || (parsedDomain.Path != "" && parsedDomain.Path != "/") {
			return errors.New("auth.cloudflare_access.team_domain must be a bare https:// origin without userinfo, path, query, or fragment")
		}
		if aud == "" {
			return errors.New("auth.cloudflare_access.audience is required when cloudflare_access auth is enabled")
		}
		if err := validateSingleLineNoNull(auth.CloudflareAccess.Audience, "auth.cloudflare_access.audience"); err != nil {
			return err
		}
		for i := 0; i < len(aud); i++ {
			if aud[i] < 0x20 || aud[i] == 0x7f {
				return errors.New("auth.cloudflare_access.audience contains invalid control characters")
			}
		}
	}
	if authMode == "oauth" || authMode == "both" {
		if err := validateOAuthConfig(auth.OAuth, workspaceRoot); err != nil {
			return err
		}
	}
	return nil
}

func validateWorkspaceConfig(ws WorkspaceConfig) error {
	if strings.TrimSpace(ws.Root) == "" {
		return errors.New("workspace.root is required")
	}
	for _, rawProj := range ws.AllowedProjects {
		if err := validateAllowedProjectEntry(rawProj); err != nil {
			return fmt.Errorf("invalid workspace.allowed_projects entry %q: %w", rawProj, err)
		}
	}
	for _, allowedHost := range ws.AllowedCloneHosts {
		if err := validateAllowedHost(allowedHost); err != nil {
			return fmt.Errorf("invalid workspace.allowed_clone_hosts entry %q: %w", allowedHost, err)
		}
	}
	for alias, targetHost := range ws.HostAliases {
		trimmedAlias := strings.TrimSpace(alias)
		if trimmedAlias == "" || strings.ContainsAny(trimmedAlias, "./\\ \t\r\n:") {
			return fmt.Errorf("invalid workspace.host_aliases key %q (must be a non-empty dot-free identifier)", alias)
		}
		if err := validateAllowedHost(targetHost); err != nil {
			return fmt.Errorf("invalid workspace.host_aliases[%q] host %q: %w", alias, targetHost, err)
		}
	}
	return nil
}

func validateRuntimeConfig(rt RuntimeConfig) error {
	if !isValidRuntimeMode(rt.DefaultMode) {
		return fmt.Errorf("invalid runtime.default_mode %q (must be auto, direct, or devcontainer)", rt.DefaultMode)
	}
	if rt.DevContainerIdleTTL.Duration < 0 {
		return errors.New("runtime.devcontainer_idle_ttl cannot be negative")
	}
	if rt.DevContainerIdleTTL.Duration > 0 && rt.DevContainerIdleTTL.Duration < time.Hour {
		return errors.New("runtime.devcontainer_idle_ttl must be 0s (disabled) or at least 1h")
	}
	for proj, ov := range rt.ProjectOverrides {
		if !isValidRuntimeMode(ov.Mode) {
			return fmt.Errorf("invalid runtime.project_overrides[%q].mode %q", proj, ov.Mode)
		}
	}
	return nil
}

func validateExecutionConfig(exec ExecutionConfig, srv ServerConfig) error {
	if exec.DefaultSyncTimeout.Duration <= 0 || exec.MaxSyncTimeout.Duration <= 0 {
		return errors.New("execution sync timeouts must be positive")
	}
	if exec.DefaultSyncTimeout.Duration > exec.MaxSyncTimeout.Duration {
		return errors.New("execution.default_sync_timeout cannot exceed execution.max_sync_timeout")
	}
	if exec.MaxSyncTasks <= 0 {
		return errors.New("execution.max_sync_tasks must be positive")
	}
	if exec.MaxBGTasks <= 0 {
		return errors.New("execution.max_bg_tasks must be positive")
	}
	if exec.BGTaskRetention.Duration < 0 {
		return errors.New("execution.bg_task_retention cannot be negative")
	}
	if err := validateServerEndpointPaths(srv); err != nil {
		return err
	}
	if exec.MaxRetainedBGTasks <= 0 {
		return errors.New("execution.max_retained_bg_tasks must be positive")
	}
	if exec.DefaultBGTimeout.Duration <= 0 || exec.MaxBGTimeout.Duration <= 0 {
		return errors.New("execution background timeouts must be positive")
	}
	if exec.DefaultBGTimeout.Duration > exec.MaxBGTimeout.Duration {
		return errors.New("execution.default_bg_timeout cannot exceed execution.max_bg_timeout")
	}
	if exec.DefaultBGWaitTimeout.Duration <= 0 || exec.MaxBGWaitTimeout.Duration <= 0 {
		return errors.New("execution bg wait timeouts must be positive")
	}
	if exec.DefaultBGWaitTimeout.Duration > exec.MaxBGWaitTimeout.Duration {
		return errors.New("execution.default_bg_wait_timeout cannot exceed execution.max_bg_wait_timeout")
	}
	if srv.ReadTimeout.Duration < 0 || srv.WriteTimeout.Duration < 0 || srv.IdleTimeout.Duration < 0 {
		return errors.New("server.read_timeout, server.write_timeout, and server.idle_timeout cannot be negative")
	}
	if srv.WriteTimeout.Duration > 0 && exec.MaxBGWaitTimeout.Duration >= srv.WriteTimeout.Duration {
		return errors.New("execution.max_bg_wait_timeout must be less than server.write_timeout")
	}
	if exec.BGWaitProgressInterval.Duration <= 0 {
		return errors.New("execution.bg_wait_progress_interval must be positive")
	}
	if exec.MaxInlineOutputBytes <= 0 {
		return errors.New("execution.max_inline_output_bytes must be positive")
	}
	if err := validateControlCLIConfig(exec.ControlCLI); err != nil {
		return err
	}
	sandboxMode := strings.ToLower(strings.TrimSpace(exec.Sandbox.Mode))
	switch sandboxMode {
	case "", "landlock", "auto", "off":
	default:
		return fmt.Errorf("invalid execution.sandbox.mode %q (must be landlock, auto, or off)", exec.Sandbox.Mode)
	}
	if exec.Sandbox.BlockTCP && sandboxMode == "off" {
		return errors.New("execution.sandbox.block_tcp cannot be enabled when execution.sandbox.mode is \"off\"")
	}
	for _, p := range exec.Sandbox.ExtraROPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" && !filepath.IsAbs(trimmed) {
			return fmt.Errorf("execution.sandbox.extra_ro_paths entry %q must be an absolute path", p)
		}
	}
	for _, p := range exec.Sandbox.ExtraRWPaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" && !filepath.IsAbs(trimmed) {
			return fmt.Errorf("execution.sandbox.extra_rw_paths entry %q must be an absolute path", p)
		}
	}
	return nil
}

func validateLoggingConfig(logging LoggingConfig, workspaceRoot string) error {
	if logging.TaskLogRetention.Duration < 0 {
		return errors.New("logging.task_log_retention cannot be negative")
	}
	if logDir := strings.TrimSpace(logging.TaskLogDir); logDir != "" && strings.TrimSpace(workspaceRoot) != "" {
		//Why: Keep task_log_dir disjoint from workspace.root so repository-controlled files or
		// symlinks cannot collide with predictable task log filenames (e.g. bg-N.log / sync-N.log).
		if pathsOverlap(logDir, workspaceRoot) {
			return fmt.Errorf("logging.task_log_dir (%q) must not overlap workspace.root (%q)", logDir, workspaceRoot)
		}
	}
	return nil
}

func validateAllowedHost(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("host entry cannot be empty")
	}
	if strings.ContainsAny(trimmed, "/\\ \t\r\n") || strings.Contains(trimmed, "://") {
		return errors.New("must be a bare hostname or host:port without scheme or path")
	}
	if h, p, err := net.SplitHostPort(trimmed); err == nil {
		if strings.TrimSpace(h) == "" || strings.TrimSpace(p) == "" {
			return errors.New("invalid host:port")
		}
		port, parseErr := strconv.ParseUint(p, 10, 16)
		if parseErr != nil || port == 0 {
			return fmt.Errorf("invalid port %q in host:port (must be 1-65535)", p)
		}
		return nil
	}
	if strings.Contains(trimmed, ":") {
		// Reject unbracketed IPv6 or malformed colons
		if ip := net.ParseIP(trimmed); ip == nil {
			return errors.New("invalid host:port syntax")
		}
	}
	return nil
}

func validateNotificationFilter(n NotificationsConfig) error {
	if n.MinBGDuration.Duration < 0 {
		return errors.New("notifications.min_bg_duration cannot be negative")
	}
	for _, kind := range n.AlwaysNotifyKinds {
		switch strings.ToLower(strings.TrimSpace(kind)) {
		case "shell", "clone", "git", "devcontainer", "review", "subagent", "external":
		default:
			return fmt.Errorf("invalid notifications.always_notify_kinds entry %q (allowed: shell, clone, git, devcontainer, review, subagent, external)", kind)
		}
	}
	return nil
}

func validateSMTPHost(raw, fieldName string) error {
	//Why: Check raw input before TrimSpace so trailing CR/LF or control bytes are rejected
	// instead of silently stripped.
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return fmt.Errorf("%s contains invalid control characters", fieldName)
		}
	}
	host := strings.TrimSpace(raw)
	if host == "" {
		return fmt.Errorf("%s is required when email notifications are enabled", fieldName)
	}
	for i := 0; i < len(host); i++ {
		if host[i] <= 0x20 || host[i] == 0x7f {
			return fmt.Errorf("%s contains invalid control or whitespace characters", fieldName)
		}
	}
	//Why: Reject bracketed IPv6 literals (e.g. "[::1]") because net.JoinHostPort wraps IPv6
	// addresses itself and would otherwise produce invalid dial targets like "[[::1]]:587".
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		return fmt.Errorf("%s must use a bare IPv6 literal without brackets", fieldName)
	}
	//Why: smtp_port is configured separately and combined via net.JoinHostPort; rejecting an
	// embedded ":port" here (while allowing bare IPv6 literals) prevents confusing dial errors.
	if net.ParseIP(host) == nil {
		if _, _, err := net.SplitHostPort(host); err == nil {
			return fmt.Errorf("%s must not include an embedded port; configure smtp_port separately", fieldName)
		}
	}
	return nil
}

func validateEmailNotification(e EmailNotificationConfig) error {
	if !e.Enabled {
		return nil
	}
	if err := validateSMTPHost(e.SMTPHost, "notifications.email.smtp_host"); err != nil {
		return err
	}
	if containsCRLF(e.Username) {
		return errors.New("notifications.email.username cannot contain CR or LF characters")
	}
	if e.SMTPPort <= 0 || e.SMTPPort > 65535 {
		return fmt.Errorf("invalid notifications.email.smtp_port %d", e.SMTPPort)
	}
	if strings.TrimSpace(e.From) == "" || containsCRLF(e.From) {
		return errors.New("notifications.email.from must be a valid single-line address")
	}
	if len(e.To) == 0 {
		return errors.New("notifications.email.to requires at least one recipient when email notifications are enabled")
	}
	for _, rcpt := range e.To {
		if strings.TrimSpace(rcpt) == "" || containsCRLF(rcpt) {
			return fmt.Errorf("invalid notifications.email.to entry %q", rcpt)
		}
	}
	if containsCRLF(e.SubjectPrefix) {
		return errors.New("notifications.email.subject_prefix cannot contain CR or LF characters")
	}
	needPass := strings.TrimSpace(e.Username) != ""
	if err := validateEnvVarName(e.PasswordEnv, "notifications.email.password_env", needPass); err != nil {
		if needPass && strings.TrimSpace(e.PasswordEnv) == "" {
			return errors.New("notifications.email.password_env is required when notifications.email.username is set")
		}
		return err
	}
	if e.SendTimeout.Duration <= 0 {
		return errors.New("notifications.email.send_timeout must be positive")
	}
	for _, st := range e.OnStatuses {
		switch strings.ToLower(strings.TrimSpace(st)) {
		case "completed", "failed", "killed", "timed_out":
		default:
			return fmt.Errorf("invalid notifications.email.on_statuses entry %q", st)
		}
	}
	return nil
}

func validateWebhookNotification(w WebhookNotificationConfig) error {
	if !w.Enabled {
		return nil
	}
	rawURL := strings.TrimSpace(w.URL)
	if rawURL == "" {
		return errors.New("notifications.webhook.url is required when webhook notifications are enabled")
	}
	for i := 0; i < len(rawURL); i++ {
		c := rawURL[i]
		if c <= 0x20 || c == 0x7f {
			return errors.New("notifications.webhook.url contains invalid control or whitespace characters")
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || (!strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https")) || strings.TrimSpace(u.Host) == "" {
		return errors.New("notifications.webhook.url must be a valid http:// or https:// URL")
	}
	if u.User != nil {
		return errors.New("notifications.webhook.url must not contain embedded credentials; use bearer_token_env or secret_env instead")
	}
	if w.Timeout.Duration <= 0 || w.Timeout.Duration > 2*time.Minute {
		return errors.New("notifications.webhook.timeout must be between 1ns and 2m")
	}
	if err := validateEnvVarName(w.BearerTokenEnv, "notifications.webhook.bearer_token_env", false); err != nil {
		return err
	}
	if err := validateEnvVarName(w.SecretEnv, "notifications.webhook.secret_env", false); err != nil {
		return err
	}
	for _, st := range w.OnStatuses {
		switch strings.ToLower(strings.TrimSpace(st)) {
		case "completed", "failed", "killed", "timed_out":
		default:
			return fmt.Errorf("invalid notifications.webhook.on_statuses entry %q", st)
		}
	}
	return nil
}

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

// isCleanEndpointPath reports whether p is a canonical absolute HTTP route path with no
// query/fragment/wildcard syntax, no ".."/"." or empty ("//") segments, and no trailing slash
// on non-root paths.
// Why: Go 1.22+ ServeMux treats unclean patterns (e.g. "/../admin", "//mcp") as unmatchable
// literals and trailing slashes as subtree redirects, silently breaking configured routes.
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
	//Why: internal/mcp/server.go mounts an additional RFC 9728 protected-resource metadata
	// route at "/.well-known/oauth-protected-resource" + mcpPath when mcpPath != "/".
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
