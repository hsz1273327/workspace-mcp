package task

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

type gitHTTPSCred struct {
	host  string // lowercased host or host:port
	user  string
	token string
}

type resolvedGiteaLogin struct {
	name     string
	rawURL   string
	host     string // lowercased host[:port]
	sshHost  string // hostname without port
	user     string
	token    string
	isDef    bool
	insecure bool
}

// ControlCredentials manages instance-level startup credentials for control-plane
// git, gh, and tea invocations. Credentials are isolated from host-mounted configs
// whenever configured, injected only into RunControlCLI and CloneRepo, and scrubbed
// from CLI outputs before returning to MCP clients.
type resolvedGitProfile struct {
	userName   string
	userEmail  string
	sshCmd     string
	isolateGit bool
}

type ControlCredentials struct {
	gitUserName     string
	gitUserEmail    string
	gitSSHCmd       string
	isolateGit      bool
	gitHostProfiles map[string]resolvedGitProfile

	ghConfigured bool
	ghHost       string
	ghToken      string
	ghConfigDir  string

	teaConfigured bool
	teaXDGDir     string
	giteaLogins   []resolvedGiteaLogin

	httpsCreds      []gitHTTPSCred
	insecureGitURLs []string
	insecureHosts   []string
	allowedHosts    map[string]struct{}
	askpassPath     string

	secrets    []string // sorted longest-first for deterministic redaction
	runtimeDir string

	closeOnce sync.Once
}

// NewControlCredentials resolves configured environment-backed credentials at startup,
// validates dedicated SSH key paths, and materializes isolated 0700/0600 runtime files
// for gh, tea, and git HTTPS askpass. Returns nil (no-op) when nothing is configured.
func NewControlCredentials(cfg config.CredentialsConfig) (*ControlCredentials, error) {
	cc := &ControlCredentials{
		gitUserName:  strings.TrimSpace(cfg.Git.UserName),
		gitUserEmail: strings.TrimSpace(cfg.Git.UserEmail),
		allowedHosts: newCloneHostSet(false),
	}

	globalSSHKey := strings.TrimSpace(cfg.Git.SSHKeyPath)
	globalKnownHosts := strings.TrimSpace(cfg.Git.SSHKnownHostsPath)
	globalStrictMode := strings.ToLower(strings.TrimSpace(cfg.Git.SSHStrictHostKeyChecking))
	if globalSSHKey != "" {
		if err := verifyReadableFile(globalSSHKey, "credentials.git.ssh_key_path"); err != nil {
			return nil, err
		}
		if globalKnownHosts != "" {
			if err := verifyReadableFile(globalKnownHosts, "credentials.git.ssh_known_hosts_path"); err != nil {
				return nil, err
			}
		}
		cc.gitSSHCmd = buildGitSSHCmd(globalSSHKey, globalKnownHosts, globalStrictMode)
	}
	if cc.gitUserName != "" || cc.gitUserEmail != "" || cc.gitSSHCmd != "" {
		cc.isolateGit = true
	}

	if len(cfg.Git.Hosts) > 0 {
		rawHosts := make([]string, 0, len(cfg.Git.Hosts))
		for h := range cfg.Git.Hosts {
			rawHosts = append(rawHosts, h)
		}
		sort.Strings(rawHosts)

		cc.gitHostProfiles = make(map[string]resolvedGitProfile, len(rawHosts))
		for _, rawHost := range rawHosts {
			normHost := strings.ToLower(strings.TrimSpace(rawHost))
			if normHost == "" {
				return nil, fmt.Errorf("credentials.git.hosts contains empty host key")
			}
			if _, dup := cc.gitHostProfiles[normHost]; dup {
				return nil, fmt.Errorf("duplicate credentials.git.hosts key %q after case-insensitive normalization", rawHost)
			}
			hc := cfg.Git.Hosts[rawHost]
			uName := firstNonEmptyStr(hc.UserName, cc.gitUserName)
			uEmail := firstNonEmptyStr(hc.UserEmail, cc.gitUserEmail)
			keyPath := firstNonEmptyStr(hc.SSHKeyPath, globalSSHKey)
			knownHosts := firstNonEmptyStr(hc.SSHKnownHostsPath, globalKnownHosts)
			strictMode := strings.ToLower(firstNonEmptyStr(hc.SSHStrictHostKeyChecking, globalStrictMode))

			if keyPath != "" {
				if strings.TrimSpace(hc.SSHKeyPath) != "" {
					if err := verifyReadableFile(keyPath, fmt.Sprintf("credentials.git.hosts[%q].ssh_key_path", rawHost)); err != nil {
						return nil, err
					}
				}
				if strings.TrimSpace(hc.SSHKnownHostsPath) != "" {
					if err := verifyReadableFile(knownHosts, fmt.Sprintf("credentials.git.hosts[%q].ssh_known_hosts_path", rawHost)); err != nil {
						return nil, err
					}
				}
			}
			sshCmd := buildGitSSHCmd(keyPath, knownHosts, strictMode)
			cc.gitHostProfiles[normHost] = resolvedGitProfile{
				userName:   uName,
				userEmail:  uEmail,
				sshCmd:     sshCmd,
				isolateGit: uName != "" || uEmail != "" || sshCmd != "",
			}
		}
	}

	for hostKey := range cfg.Git.Hosts {
		cc.addAllowedHost(hostKey)
	}
	for _, rawInsecure := range cfg.Git.InsecureURLs {
		trimmed := strings.TrimSpace(rawInsecure)
		if trimmed == "" {
			continue
		}
		normalizedURL := trimmed
		if !strings.Contains(normalizedURL, "://") {
			normalizedURL = "https://" + normalizedURL
		}
		if parsed, err := url.Parse(normalizedURL); err == nil && parsed.Host != "" {
			host := strings.ToLower(parsed.Host)
			cc.insecureGitURLs = append(cc.insecureGitURLs, strings.TrimRight(normalizedURL, "/"))
			if !containsString(cc.insecureHosts, host) {
				cc.insecureHosts = append(cc.insecureHosts, host)
			}
			cc.addAllowedHost(host)
		}
	}

	secretSet := map[string]struct{}{}
	addSecret := func(tok string) {
		if tok == "" {
			return
		}
		secretSet[tok] = struct{}{}
		if esc := url.QueryEscape(tok); esc != "" && esc != tok {
			secretSet[esc] = struct{}{}
		}
	}

	httpsByHost := map[string]gitHTTPSCred{}

	// GitHub credentials
	if tokenEnv := strings.TrimSpace(cfg.GitHub.TokenEnv); tokenEnv != "" {
		tok := strings.TrimSpace(os.Getenv(tokenEnv))
		if tok == "" {
			return nil, fmt.Errorf("credentials.github.token_env %q is not set or empty", tokenEnv)
		}
		ghHost := strings.ToLower(strings.TrimSpace(cfg.GitHub.Host))
		if ghHost == "" {
			ghHost = "github.com"
		}
		cc.ghConfigured = true
		cc.ghHost = ghHost
		cc.ghToken = tok
		cc.addAllowedHost(ghHost)
		addSecret(tok)
		httpsByHost[ghHost] = gitHTTPSCred{
			host:  ghHost,
			user:  "x-access-token",
			token: tok,
		}
	}

	// Gitea credentials (sorted by login name for determinism)
	var giteaLogins []resolvedGiteaLogin
	if len(cfg.Gitea) > 0 {
		names := make([]string, 0, len(cfg.Gitea))
		for rawName := range cfg.Gitea {
			names = append(names, rawName)
		}
		sort.Strings(names)

		hasDefault := false
		for _, rawName := range names {
			entry := cfg.Gitea[rawName]
			name := strings.TrimSpace(rawName)
			tokenEnv := strings.TrimSpace(entry.TokenEnv)
			tok := strings.TrimSpace(os.Getenv(tokenEnv))
			if tok == "" {
				return nil, fmt.Errorf("credentials.gitea[%q].token_env %q is not set or empty", name, tokenEnv)
			}
			parsedURL, err := url.Parse(strings.TrimSpace(entry.URL))
			if err != nil || strings.TrimSpace(parsedURL.Host) == "" {
				return nil, fmt.Errorf("credentials.gitea[%q].url %q is invalid", name, entry.URL)
			}
			normHost := normalizeHTTPSHost(parsedURL)
			sshHost := strings.ToLower(parsedURL.Hostname())
			user := strings.TrimSpace(entry.User)
			if entry.Default {
				hasDefault = true
			}
			giteaLogins = append(giteaLogins, resolvedGiteaLogin{
				name:     name,
				rawURL:   strings.TrimRight(strings.TrimSpace(entry.URL), "/"),
				host:     normHost,
				sshHost:  sshHost,
				user:     user,
				token:    tok,
				isDef:    entry.Default,
				insecure: entry.Insecure,
			})
			addSecret(tok)
		}
		if !hasDefault && len(giteaLogins) > 0 {
			giteaLogins[0].isDef = true
		}
		seenInsecure := map[string]struct{}{}
		for _, login := range giteaLogins {
			credUser := login.user
			if credUser == "" {
				credUser = "oauth2"
			}
			if _, exists := httpsByHost[login.host]; !exists || login.isDef {
				httpsByHost[login.host] = gitHTTPSCred{
					host:  login.host,
					user:  credUser,
					token: login.token,
				}
			}
			cc.addAllowedHost(login.host)
			cc.addAllowedHost(login.sshHost)
			if login.insecure {
				if _, seen := seenInsecure[login.rawURL]; !seen {
					seenInsecure[login.rawURL] = struct{}{}
					cc.insecureGitURLs = append(cc.insecureGitURLs, login.rawURL)
				}
				if login.host != "" && !containsString(cc.insecureHosts, login.host) {
					cc.insecureHosts = append(cc.insecureHosts, login.host)
				}
				if login.sshHost != "" && !containsString(cc.insecureHosts, login.sshHost) {
					cc.insecureHosts = append(cc.insecureHosts, login.sshHost)
				}
			}
		}
		cc.teaConfigured = true
		cc.giteaLogins = giteaLogins
	}

	if len(httpsByHost) > 0 {
		hosts := make([]string, 0, len(httpsByHost))
		for h := range httpsByHost {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		cc.httpsCreds = make([]gitHTTPSCred, 0, len(hosts))
		for _, h := range hosts {
			cc.httpsCreds = append(cc.httpsCreds, httpsByHost[h])
		}
	}

	// If nothing is configured at all, return nil so callers use default fallback behavior.
	if !cc.isolateGit && len(cc.gitHostProfiles) == 0 && !cc.ghConfigured && !cc.teaConfigured && len(cc.insecureGitURLs) == 0 {
		return nil, nil
	}

	for s := range secretSet {
		cc.secrets = append(cc.secrets, s)
	}
	sort.Slice(cc.secrets, func(i, j int) bool {
		if len(cc.secrets[i]) != len(cc.secrets[j]) {
			return len(cc.secrets[i]) > len(cc.secrets[j])
		}
		return cc.secrets[i] < cc.secrets[j]
	})

	// Materialize private runtime directory only when gh, tea, or git HTTPS askpass needs disk files.
	if cc.ghConfigured || cc.teaConfigured || len(cc.httpsCreds) > 0 {
		rtDir, err := os.MkdirTemp("", "workspace-mcp-cred-*")
		if err != nil {
			return nil, fmt.Errorf("create runtime credentials dir: %w", err)
		}
		if err := os.Chmod(rtDir, 0o700); err != nil {
			_ = os.RemoveAll(rtDir)
			return nil, fmt.Errorf("chmod runtime credentials dir: %w", err)
		}
		cc.runtimeDir = rtDir

		if cc.ghConfigured {
			ghDir := filepath.Join(rtDir, "gh")
			if err := os.MkdirAll(ghDir, 0o700); err != nil {
				cc.Close()
				return nil, fmt.Errorf("create isolated gh config dir: %w", err)
			}
			cc.ghConfigDir = ghDir
		}

		if cc.teaConfigured {
			xdgDir := filepath.Join(rtDir, "xdg")
			teaDir := filepath.Join(xdgDir, "tea")
			if err := os.MkdirAll(teaDir, 0o700); err != nil {
				cc.Close()
				return nil, fmt.Errorf("create isolated tea config dir: %w", err)
			}
			teaCfgPath := filepath.Join(teaDir, "config.yml")
			if err := os.WriteFile(teaCfgPath, []byte(renderTeaConfigYAML(giteaLogins)), 0o600); err != nil {
				cc.Close()
				return nil, fmt.Errorf("write isolated tea config: %w", err)
			}
			cc.teaXDGDir = xdgDir
		}

		if len(cc.httpsCreds) > 0 {
			askpassPath := filepath.Join(rtDir, "git-askpass.sh")
			if err := os.WriteFile(askpassPath, []byte(gitAskpassScript), 0o700); err != nil {
				cc.Close()
				return nil, fmt.Errorf("write git askpass helper: %w", err)
			}
			cc.askpassPath = askpassPath
		}
	}

	return cc, nil
}

// Close removes the ephemeral runtime credentials directory (idempotent).
func (c *ControlCredentials) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		if c.runtimeDir != "" {
			_ = os.RemoveAll(c.runtimeDir)
		}
	})
}

// Summary returns non-sensitive startup metadata for structured logging.
func (c *ControlCredentials) Summary() map[string]any {
	if c == nil {
		return map[string]any{"configured": false}
	}
	hasGitIdentity := c.gitUserName != "" || c.gitUserEmail != ""
	hasGitSSH := c.gitSSHCmd != ""
	for _, prof := range c.gitHostProfiles {
		if prof.userName != "" || prof.userEmail != "" {
			hasGitIdentity = true
		}
		if prof.sshCmd != "" {
			hasGitSSH = true
		}
	}
	return map[string]any{
		"configured":               true,
		"git_identity":             hasGitIdentity,
		"git_ssh_key":              hasGitSSH,
		"git_host_overrides_count": len(c.gitHostProfiles),
		"github_configured":        c.ghConfigured,
		"github_host":              c.ghHost,
		"gitea_configured":         c.teaConfigured,
		"https_hosts_count":        len(c.httpsCreds),
	}
}

// RedactSecrets scrubs all resolved credential tokens from raw bytes before output or log persistence.
func (c *ControlCredentials) RedactSecrets(raw []byte) []byte {
	if c == nil || len(c.secrets) == 0 || len(raw) == 0 {
		return raw
	}
	out := raw
	placeholder := []byte("[REDACTED]")
	for _, secret := range c.secrets {
		needle := []byte(secret)
		if bytes.Contains(out, needle) {
			out = bytes.ReplaceAll(out, needle, placeholder)
		}
	}
	return out
}

// SecretValues returns a copy of all resolved secret values for registration with
// OutputProcessor value-based redaction.
func (c *ControlCredentials) SecretValues() []string {
	if c == nil || len(c.secrets) == 0 {
		return nil
	}
	return append([]string(nil), c.secrets...)
}

// RedactMaxLen returns the longest resolved secret length in bytes.
func (c *ControlCredentials) RedactMaxLen() int {
	if c == nil || len(c.secrets) == 0 {
		return 0
	}
	return len(c.secrets[0])
}

// AllowedGitHosts returns configured/trusted Git host entries (including built-in forge hosts).
func (c *ControlCredentials) AllowedGitHosts() []string {
	out := mapCloneHostSetKeys(builtinCloneHosts)
	if c == nil {
		return out
	}
	for host := range c.allowedHosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

// InsecureGitHosts returns configured insecure Git host entries allowed for plaintext http.
func (c *ControlCredentials) InsecureGitHosts() []string {
	if c == nil || len(c.insecureHosts) == 0 {
		return nil
	}
	out := append([]string(nil), c.insecureHosts...)
	sort.Strings(out)
	return out
}

// AddAllowedHosts registers additional trusted/allowed clone hosts on this credential scope.
func (c *ControlCredentials) AddAllowedHosts(hosts ...string) {
	if c == nil {
		return
	}
	if c.allowedHosts == nil {
		c.allowedHosts = newCloneHostSet(false)
	}
	for _, host := range hosts {
		addCloneHostVariants(c.allowedHosts, host)
	}
}

func verifyReadableFile(path, field string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("%s %q is not accessible: %w", field, path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s %q must be a file, not a directory", field, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("%s %q is not readable: %w", field, path, err)
	}
	_ = f.Close()
	return nil
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
