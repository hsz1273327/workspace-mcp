package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

func validateCredentialsConfig(c CredentialsConfig, workspaceRoot string) error {
	if err := validateSingleLineNoNull(c.Git.UserName, "credentials.git.user_name"); err != nil {
		return err
	}
	if err := validateSingleLineNoNull(c.Git.UserEmail, "credentials.git.user_email"); err != nil {
		return err
	}
	if err := validateSingleLineNoNull(c.Git.SSHKeyPath, "credentials.git.ssh_key_path"); err != nil {
		return err
	}
	if p := strings.TrimSpace(c.Git.SSHKeyPath); p != "" {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("credentials.git.ssh_key_path %q must be an absolute path", c.Git.SSHKeyPath)
		}
		if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(p, workspaceRoot) {
			return fmt.Errorf("credentials.git.ssh_key_path %q must not overlap workspace.root %q", c.Git.SSHKeyPath, workspaceRoot)
		}
	}
	if err := validateSingleLineNoNull(c.Git.SSHKnownHostsPath, "credentials.git.ssh_known_hosts_path"); err != nil {
		return err
	}
	if p := strings.TrimSpace(c.Git.SSHKnownHostsPath); p != "" {
		if !filepath.IsAbs(p) {
			return fmt.Errorf("credentials.git.ssh_known_hosts_path %q must be an absolute path", c.Git.SSHKnownHostsPath)
		}
		if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(p, workspaceRoot) {
			return fmt.Errorf("credentials.git.ssh_known_hosts_path %q must not overlap workspace.root %q", c.Git.SSHKnownHostsPath, workspaceRoot)
		}
	}
	switch strings.ToLower(strings.TrimSpace(c.Git.SSHStrictHostKeyChecking)) {
	case "", "yes", "accept-new", "no":
	default:
		return fmt.Errorf("invalid credentials.git.ssh_strict_host_key_checking %q (must be yes, accept-new, or no)", c.Git.SSHStrictHostKeyChecking)
	}
	if strings.TrimSpace(c.Git.SSHKeyPath) == "" {
		if strings.TrimSpace(c.Git.SSHKnownHostsPath) != "" {
			return errors.New("credentials.git.ssh_key_path is required when credentials.git.ssh_known_hosts_path is set")
		}
		if strings.TrimSpace(c.Git.SSHStrictHostKeyChecking) != "" {
			return errors.New("credentials.git.ssh_key_path is required when credentials.git.ssh_strict_host_key_checking is set")
		}
	}

	for _, rawURL := range c.Git.InsecureURLs {
		if err := validateSingleLineNoNull(rawURL, "credentials.git.insecure_urls"); err != nil {
			return err
		}
		trimmed := strings.TrimSpace(rawURL)
		if trimmed == "" {
			return errors.New("credentials.git.insecure_urls entries cannot be empty")
		}
		hostPart := trimmed
		if strings.Contains(hostPart, "://") {
			u, err := url.Parse(hostPart)
			if err != nil || strings.TrimSpace(u.Host) == "" {
				return fmt.Errorf("invalid credentials.git.insecure_urls entry %q", rawURL)
			}
			if u.Scheme != "http" && u.Scheme != "https" {
				return fmt.Errorf("invalid credentials.git.insecure_urls entry %q: scheme must be http or https", rawURL)
			}
			hostPart = u.Host
		}
		if err := validateAllowedHost(hostPart); err != nil {
			return fmt.Errorf("invalid credentials.git.insecure_urls entry %q: %w", rawURL, err)
		}
	}

	if len(c.Git.Hosts) > 0 {
		seenGitHosts := make(map[string]struct{}, len(c.Git.Hosts))
		for rawHost, hc := range c.Git.Hosts {
			normHost := strings.ToLower(strings.TrimSpace(rawHost))
			if normHost == "" || strings.Contains(normHost, "://") || strings.ContainsAny(normHost, " \t\r\n/\\?#\x00") {
				return fmt.Errorf("invalid credentials.git.hosts key %q: must be a bare host or host:port without scheme, path, or whitespace", rawHost)
			}
			if strings.Contains(normHost, ":") {
				h, portStr, splitErr := net.SplitHostPort(normHost)
				if splitErr != nil || strings.TrimSpace(h) == "" || strings.TrimSpace(portStr) == "" {
					return fmt.Errorf("invalid credentials.git.hosts key %q: invalid host:port", rawHost)
				}
				if portNum, pErr := strconv.Atoi(portStr); pErr != nil || portNum <= 0 || portNum > 65535 {
					return fmt.Errorf("invalid credentials.git.hosts key %q: invalid port %q", rawHost, portStr)
				}
			}
			if _, dup := seenGitHosts[normHost]; dup {
				return fmt.Errorf("duplicate credentials.git.hosts key %q after case-insensitive normalization", rawHost)
			}
			seenGitHosts[normHost] = struct{}{}

			prefix := fmt.Sprintf("credentials.git.hosts[%q]", rawHost)
			if err := validateSingleLineNoNull(hc.UserName, prefix+".user_name"); err != nil {
				return err
			}
			if err := validateSingleLineNoNull(hc.UserEmail, prefix+".user_email"); err != nil {
				return err
			}
			if err := validateSingleLineNoNull(hc.SSHKeyPath, prefix+".ssh_key_path"); err != nil {
				return err
			}
			if p := strings.TrimSpace(hc.SSHKeyPath); p != "" {
				if !filepath.IsAbs(p) {
					return fmt.Errorf("%s.ssh_key_path %q must be an absolute path", prefix, hc.SSHKeyPath)
				}
				if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(p, workspaceRoot) {
					return fmt.Errorf("%s.ssh_key_path %q must not overlap workspace.root %q", prefix, hc.SSHKeyPath, workspaceRoot)
				}
			}
			if err := validateSingleLineNoNull(hc.SSHKnownHostsPath, prefix+".ssh_known_hosts_path"); err != nil {
				return err
			}
			if p := strings.TrimSpace(hc.SSHKnownHostsPath); p != "" {
				if !filepath.IsAbs(p) {
					return fmt.Errorf("%s.ssh_known_hosts_path %q must be an absolute path", prefix, hc.SSHKnownHostsPath)
				}
				if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(p, workspaceRoot) {
					return fmt.Errorf("%s.ssh_known_hosts_path %q must not overlap workspace.root %q", prefix, hc.SSHKnownHostsPath, workspaceRoot)
				}
			}
			switch strings.ToLower(strings.TrimSpace(hc.SSHStrictHostKeyChecking)) {
			case "", "yes", "accept-new", "no":
			default:
				return fmt.Errorf("invalid %s.ssh_strict_host_key_checking %q (must be yes, accept-new, or no)", prefix, hc.SSHStrictHostKeyChecking)
			}
			effectiveSSHKey := strings.TrimSpace(hc.SSHKeyPath)
			if effectiveSSHKey == "" {
				effectiveSSHKey = strings.TrimSpace(c.Git.SSHKeyPath)
			}
			if effectiveSSHKey == "" {
				if strings.TrimSpace(hc.SSHKnownHostsPath) != "" {
					return fmt.Errorf("%s.ssh_key_path (or global credentials.git.ssh_key_path) is required when ssh_known_hosts_path is set", prefix)
				}
				if strings.TrimSpace(hc.SSHStrictHostKeyChecking) != "" {
					return fmt.Errorf("%s.ssh_key_path (or global credentials.git.ssh_key_path) is required when ssh_strict_host_key_checking is set", prefix)
				}
			}
		}
	}

	if err := validateEnvVarName(c.GitHub.TokenEnv, "credentials.github.token_env", false); err != nil {
		return err
	}
	if ghHost := strings.TrimSpace(c.GitHub.Host); ghHost != "" {
		if err := validateAllowedHost(ghHost); err != nil {
			return fmt.Errorf("invalid credentials.github.host %q: %w", c.GitHub.Host, err)
		}
		if strings.TrimSpace(c.GitHub.TokenEnv) == "" {
			return errors.New("credentials.github.token_env is required when credentials.github.host is set")
		}
	}

	seenNames := make(map[string]struct{}, len(c.Gitea))
	defaultCount := 0
	for rawName, entry := range c.Gitea {
		name := strings.TrimSpace(rawName)
		if name == "" || strings.ContainsAny(name, " \t\r\n:\"'\x00") {
			return fmt.Errorf("invalid credentials.gitea key %q (must be a non-empty identifier without whitespace, quotes, or colons)", rawName)
		}
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("duplicate credentials.gitea login name %q", name)
		}
		seenNames[name] = struct{}{}

		prefix := fmt.Sprintf("credentials.gitea[%q]", name)
		if strings.TrimSpace(entry.URL) == "" {
			return fmt.Errorf("%s.url is required", prefix)
		}
		if err := validateHTTPTargetURL(strings.TrimSpace(entry.URL), prefix+".url"); err != nil {
			return err
		}
		if err := validateEnvVarName(entry.TokenEnv, prefix+".token_env", true); err != nil {
			return err
		}
		if err := validateSingleLineNoNull(entry.User, prefix+".user"); err != nil {
			return err
		}
		if entry.Default {
			defaultCount++
		}
	}
	if defaultCount > 1 {
		return fmt.Errorf("credentials.gitea permits at most one default login (found %d)", defaultCount)
	}
	return nil
}

func validateSingleLineNoNull(v, field string) error {
	if containsCRLF(v) || strings.ContainsRune(v, 0) {
		return fmt.Errorf("%s cannot contain CR, LF, or null characters", field)
	}
	return nil
}

// SecretEnvNames returns all explicitly configured secret environment variable names
// across the config so OutputProcessor.FilterEnv can strip them verbatim regardless of naming.
func (c *Config) SecretEnvNames() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(name string) {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			seen[trimmed] = struct{}{}
		}
	}

	add(c.Sideload.Assets.SyncBasicAuthPassEnv)
	add(c.Sideload.Assets.SyncBearerTokenEnv)
	add(c.Sideload.Assets.OutboxSyncBasicAuthPassEnv)
	add(c.Sideload.Assets.OutboxSyncBearerTokenEnv)

	add(c.Preview.RedisPasswordEnv)
	add(c.Preview.SigningSecretEnv)

	add(c.Server.InternalListener.BearerTokenEnv)

	add(c.Auth.OAuth.Builtin.ClientSecretEnv)
	add(c.Auth.OAuth.Builtin.AdminPasswordEnv)
	add(c.Auth.OAuth.Builtin.SigningSecretEnv)
	for _, cl := range c.Auth.OAuth.Builtin.Clients {
		add(cl.ClientSecretEnv)
	}

	add(c.Credentials.GitHub.TokenEnv)
	for _, g := range c.Credentials.Gitea {
		add(g.TokenEnv)
	}

	for _, envName := range c.Sideload.Subagent.APIKeyEnvs {
		add(envName)
	}
	add(c.Sideload.Subagent.ReviewHTTP.BearerTokenEnv)

	add(c.Sideload.Blender.AuthTokenEnv)
	for _, envName := range c.Sideload.ComfyUI.HeadersEnv {
		add(envName)
	}
	for _, ct := range c.Sideload.CustomAPITools {
		for _, ep := range ct.Endpoints {
			for _, envName := range ep.HeadersEnv {
				add(envName)
			}
		}
	}
	for _, srv := range c.Sideload.MCPServers {
		for _, envName := range srv.HeadersEnv {
			add(envName)
		}
	}

	add(c.Notifications.Email.PasswordEnv)
	add(c.Notifications.Webhook.BearerTokenEnv)
	add(c.Notifications.Webhook.SecretEnv)

	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}
