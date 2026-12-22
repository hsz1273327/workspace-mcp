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
	allowedHostsMu  sync.RWMutex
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

	if err := cc.configureGitCredentials(cfg.Git); err != nil {
		return nil, err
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

	if err := cc.configureGitHubCredentials(cfg.GitHub, addSecret, httpsByHost); err != nil {
		return nil, err
	}
	if err := cc.configureGiteaCredentials(cfg.Gitea, addSecret, httpsByHost); err != nil {
		return nil, err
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

	if err := cc.materializeRuntimeFiles(); err != nil {
		return nil, err
	}

	return cc, nil
}

func (c *ControlCredentials) configureGitCredentials(cfg config.GitCredentialsConfig) error {
	globalSSHKey := strings.TrimSpace(cfg.SSHKeyPath)
	globalKnownHosts := strings.TrimSpace(cfg.SSHKnownHostsPath)
	globalStrictMode := strings.ToLower(strings.TrimSpace(cfg.SSHStrictHostKeyChecking))
	if globalSSHKey != "" {
		if err := verifyReadableFile(globalSSHKey, "credentials.git.ssh_key_path"); err != nil {
			return err
		}
		if globalKnownHosts != "" {
			if err := verifyReadableFile(globalKnownHosts, "credentials.git.ssh_known_hosts_path"); err != nil {
				return err
			}
		}
		c.gitSSHCmd = buildGitSSHCmd(globalSSHKey, globalKnownHosts, globalStrictMode)
	}
	if c.gitUserName != "" || c.gitUserEmail != "" || c.gitSSHCmd != "" {
		c.isolateGit = true
	}

	if len(cfg.Hosts) > 0 {
		rawHosts := make([]string, 0, len(cfg.Hosts))
		for h := range cfg.Hosts {
			rawHosts = append(rawHosts, h)
		}
		sort.Strings(rawHosts)

		c.gitHostProfiles = make(map[string]resolvedGitProfile, len(rawHosts))
		for _, rawHost := range rawHosts {
			normHost := strings.ToLower(strings.TrimSpace(rawHost))
			if normHost == "" {
				return fmt.Errorf("credentials.git.hosts contains empty host key")
			}
			if _, dup := c.gitHostProfiles[normHost]; dup {
				return fmt.Errorf("duplicate credentials.git.hosts key %q after case-insensitive normalization", rawHost)
			}
			hc := cfg.Hosts[rawHost]
			uName := firstNonEmptyStr(hc.UserName, c.gitUserName)
			uEmail := firstNonEmptyStr(hc.UserEmail, c.gitUserEmail)
			keyPath := firstNonEmptyStr(hc.SSHKeyPath, globalSSHKey)
			knownHosts := firstNonEmptyStr(hc.SSHKnownHostsPath, globalKnownHosts)
			strictMode := strings.ToLower(firstNonEmptyStr(hc.SSHStrictHostKeyChecking, globalStrictMode))

			if keyPath != "" {
				if strings.TrimSpace(hc.SSHKeyPath) != "" {
					if err := verifyReadableFile(keyPath, fmt.Sprintf("credentials.git.hosts[%q].ssh_key_path", rawHost)); err != nil {
						return err
					}
				}
				if strings.TrimSpace(hc.SSHKnownHostsPath) != "" {
					if err := verifyReadableFile(knownHosts, fmt.Sprintf("credentials.git.hosts[%q].ssh_known_hosts_path", rawHost)); err != nil {
						return err
					}
				}
			}
			sshCmd := buildGitSSHCmd(keyPath, knownHosts, strictMode)
			c.gitHostProfiles[normHost] = resolvedGitProfile{
				userName:   uName,
				userEmail:  uEmail,
				sshCmd:     sshCmd,
				isolateGit: uName != "" || uEmail != "" || sshCmd != "",
			}
		}
	}

	for hostKey := range cfg.Hosts {
		c.addAllowedHost(hostKey)
	}
	for _, rawInsecure := range cfg.InsecureURLs {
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
			c.insecureGitURLs = append(c.insecureGitURLs, strings.TrimRight(normalizedURL, "/"))
			if !containsString(c.insecureHosts, host) {
				c.insecureHosts = append(c.insecureHosts, host)
			}
			c.addAllowedHost(host)
		}
	}
	return nil
}

func (c *ControlCredentials) configureGitHubCredentials(cfg config.GitHubCredentialsConfig, addSecret func(string), httpsByHost map[string]gitHTTPSCred) error {
	tokenEnv := strings.TrimSpace(cfg.TokenEnv)
	if tokenEnv == "" {
		return nil
	}
	tok := strings.TrimSpace(os.Getenv(tokenEnv))
	if tok == "" {
		return fmt.Errorf("credentials.github.token_env %q is not set or empty", tokenEnv)
	}
	ghHost := strings.ToLower(strings.TrimSpace(cfg.Host))
	if ghHost == "" {
		ghHost = "github.com"
	}
	c.ghConfigured = true
	c.ghHost = ghHost
	c.ghToken = tok
	c.addAllowedHost(ghHost)
	addSecret(tok)
	httpsByHost[ghHost] = gitHTTPSCred{
		host:  ghHost,
		user:  "x-access-token",
		token: tok,
	}
	return nil
}

func (c *ControlCredentials) configureGiteaCredentials(giteaCfg map[string]config.GiteaCredentialsConfig, addSecret func(string), httpsByHost map[string]gitHTTPSCred) error {
	if len(giteaCfg) == 0 {
		return nil
	}
	names := make([]string, 0, len(giteaCfg))
	for rawName := range giteaCfg {
		names = append(names, rawName)
	}
	sort.Strings(names)

	var giteaLogins []resolvedGiteaLogin
	hasDefault := false
	for _, rawName := range names {
		entry := giteaCfg[rawName]
		name := strings.TrimSpace(rawName)
		tokenEnv := strings.TrimSpace(entry.TokenEnv)
		tok := strings.TrimSpace(os.Getenv(tokenEnv))
		if tok == "" {
			return fmt.Errorf("credentials.gitea[%q].token_env %q is not set or empty", name, tokenEnv)
		}
		parsedURL, err := url.Parse(strings.TrimSpace(entry.URL))
		if err != nil || strings.TrimSpace(parsedURL.Host) == "" {
			return fmt.Errorf("credentials.gitea[%q].url %q is invalid", name, entry.URL)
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
		c.addAllowedHost(login.host)
		c.addAllowedHost(login.sshHost)
		if login.insecure {
			if _, seen := seenInsecure[login.rawURL]; !seen {
				seenInsecure[login.rawURL] = struct{}{}
				c.insecureGitURLs = append(c.insecureGitURLs, login.rawURL)
			}
			if login.host != "" && !containsString(c.insecureHosts, login.host) {
				c.insecureHosts = append(c.insecureHosts, login.host)
			}
			if login.sshHost != "" && !containsString(c.insecureHosts, login.sshHost) {
				c.insecureHosts = append(c.insecureHosts, login.sshHost)
			}
		}
	}
	c.teaConfigured = true
	c.giteaLogins = giteaLogins
	return nil
}

// materializeRuntimeFiles creates the private runtime directory only when gh, tea,
// or git HTTPS askpass needs disk files.
func (c *ControlCredentials) materializeRuntimeFiles() error {
	if !c.ghConfigured && !c.teaConfigured && len(c.httpsCreds) == 0 {
		return nil
	}
	rtDir, err := os.MkdirTemp("", "workspace-mcp-cred-*")
	if err != nil {
		return fmt.Errorf("create runtime credentials dir: %w", err)
	}
	if err := os.Chmod(rtDir, 0o700); err != nil {
		_ = os.RemoveAll(rtDir)
		return fmt.Errorf("chmod runtime credentials dir: %w", err)
	}
	c.runtimeDir = rtDir

	if c.ghConfigured {
		ghDir := filepath.Join(rtDir, "gh")
		if err := os.MkdirAll(ghDir, 0o700); err != nil {
			c.Close()
			return fmt.Errorf("create isolated gh config dir: %w", err)
		}
		c.ghConfigDir = ghDir
	}

	if c.teaConfigured {
		xdgDir := filepath.Join(rtDir, "xdg")
		teaDir := filepath.Join(xdgDir, "tea")
		if err := os.MkdirAll(teaDir, 0o700); err != nil {
			c.Close()
			return fmt.Errorf("create isolated tea config dir: %w", err)
		}
		teaCfgPath := filepath.Join(teaDir, "config.yml")
		if err := os.WriteFile(teaCfgPath, []byte(renderTeaConfigYAML(c.giteaLogins)), 0o600); err != nil {
			c.Close()
			return fmt.Errorf("write isolated tea config: %w", err)
		}
		c.teaXDGDir = xdgDir
	}

	if len(c.httpsCreds) > 0 {
		askpassPath := filepath.Join(rtDir, "git-askpass.sh")
		if err := os.WriteFile(askpassPath, []byte(gitAskpassScript), 0o700); err != nil {
			c.Close()
			return fmt.Errorf("write git askpass helper: %w", err)
		}
		c.askpassPath = askpassPath
	}
	return nil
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
	c.allowedHostsMu.RLock()
	for host := range c.allowedHosts {
		out = append(out, host)
	}
	c.allowedHostsMu.RUnlock()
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
	//Why: SetCredentials and SetAllowedCloneHosts invoke AddAllowedHosts outside Manager.mu,
	// so allowedHosts must be synchronized against concurrent git command preparation readers.
	c.allowedHostsMu.Lock()
	defer c.allowedHostsMu.Unlock()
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
