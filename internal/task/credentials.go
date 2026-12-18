package task

import (
	"bytes"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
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

// PrepareCommand augments baseEnv (already filtered by OutputProcessor.FilterEnv) and CLI args
// with isolated startup credentials for the given control-plane CLI ("git", "gh", or "tea")
// using global defaults (no per-host override).
func (c *ControlCredentials) PrepareCommand(cli string, baseEnv []string, args []string) ([]string, []string) {
	return c.PrepareCommandForHost(cli, "", baseEnv, args)
}

// PrepareCommandForHost augments baseEnv and CLI args with isolated startup credentials for the
// given control-plane CLI ("git", "gh", or "tea"), applying per-host git identity and SSH key
// overrides when targetHost matches credentials.git.hosts (exact host:port -> hostname -> global).
func (c *ControlCredentials) PrepareCommandForHost(cli, targetHost string, baseEnv []string, args []string) ([]string, []string) {
	if c == nil {
		return baseEnv, args
	}
	switch cli {
	case "git":
		return c.prepareGit(targetHost, baseEnv, args)
	case "gh":
		return c.prepareGH(baseEnv, args)
	case "tea":
		return c.prepareTea(baseEnv, args)
	default:
		return baseEnv, args
	}
}

func (c *ControlCredentials) resolveGitProfile(targetHost string) resolvedGitProfile {
	def := resolvedGitProfile{
		userName:   c.gitUserName,
		userEmail:  c.gitUserEmail,
		sshCmd:     c.gitSSHCmd,
		isolateGit: c.isolateGit,
	}
	h := strings.ToLower(strings.TrimSpace(targetHost))
	if h == "" {
		// Host-less control-plane commands keep the legacy global identity behavior.
		return def
	}
	hostOnly := hostWithoutPort(h)
	if len(c.gitHostProfiles) > 0 {
		if prof, ok := c.gitHostProfiles[h]; ok {
			return prof
		}
		if hostOnly != h {
			if prof, ok := c.gitHostProfiles[hostOnly]; ok {
				return prof
			}
		}
	}
	// Global identity/SSH credentials apply only to explicitly configured hosts or
	// known forge/allowed host names; never blindly send the global SSH key to an
	// arbitrary unknown host.
	if c.isTrustedGlobalHost(h, hostOnly) {
		return def
	}
	return resolvedGitProfile{}
}

func (c *ControlCredentials) isTrustedGlobalHost(full, hostOnly string) bool {
	if c == nil {
		return false
	}
	if _, ok := builtinCloneHosts[hostOnly]; ok {
		return true
	}
	if c.allowedHosts != nil {
		if _, ok := c.allowedHosts[full]; ok {
			return true
		}
		if _, ok := c.allowedHosts[hostOnly]; ok {
			return true
		}
	}
	return false
}

func (c *ControlCredentials) addAllowedHost(raw string) {
	if c == nil || c.allowedHosts == nil {
		return
	}
	addCloneHostVariants(c.allowedHosts, raw)
}

func containsString(values []string, needle string) bool {
	for _, v := range values {
		if v == needle {
			return true
		}
	}
	return false
}

func (c *ControlCredentials) prepareGit(targetHost string, baseEnv []string, args []string) ([]string, []string) {
	prof := c.resolveGitProfile(targetHost)
	//Why: Scope injected GIT_ASKPASS credentials to targetHost whenever a target host is known,
	// preventing a git subprocess operating on one repository/host from ever receiving HTTPS tokens
	// belonging to another configured forge host.
	activeHTTPSCreds := c.httpsCreds
	if trimmedHost := strings.TrimSpace(targetHost); trimmedHost != "" && len(c.httpsCreds) > 0 {
		activeHTTPSCreds = make([]gitHTTPSCred, 0, 1)
		for _, cred := range c.httpsCreds {
			if forgeHostMatches(trimmedHost, cred.host) {
				activeHTTPSCreds = append(activeHTTPSCreds, cred)
			}
		}
	}
	if !prof.isolateGit && len(c.httpsCreds) == 0 && len(c.insecureGitURLs) == 0 {
		return baseEnv, args
	}
	if !prof.isolateGit && len(activeHTTPSCreds) == 0 && len(c.insecureGitURLs) == 0 {
		return filterEnvKeys(baseEnv, nil, "WORKSPACE_MCP_GIT_CRED_"), args
	}

	var prefixArgs []string
	if prof.userName != "" {
		prefixArgs = append(prefixArgs, "-c", "user.name="+prof.userName)
	}
	if prof.userEmail != "" {
		prefixArgs = append(prefixArgs, "-c", "user.email="+prof.userEmail)
	}
	if len(c.httpsCreds) > 0 {
		// Clear any host/system credential helper so only our scoped GIT_ASKPASS handles configured hosts.
		prefixArgs = append(prefixArgs, "-c", "credential.helper=")
	}
	for _, u := range c.insecureGitURLs {
		prefixArgs = append(prefixArgs, "-c", "http."+u+".sslVerify=false")
	}

	var finalArgs []string
	if len(prefixArgs) > 0 {
		finalArgs = make([]string, 0, len(prefixArgs)+len(args))
		finalArgs = append(finalArgs, prefixArgs...)
		finalArgs = append(finalArgs, args...)
	} else {
		finalArgs = args
	}

	dropKeys := map[string]struct{}{}
	if prof.isolateGit {
		dropKeys["GIT_CONFIG_GLOBAL"] = struct{}{}
	}
	if prof.sshCmd != "" {
		dropKeys["GIT_SSH"] = struct{}{}
		dropKeys["GIT_SSH_COMMAND"] = struct{}{}
		dropKeys["SSH_AUTH_SOCK"] = struct{}{}
	}
	if len(c.httpsCreds) > 0 {
		dropKeys["GIT_ASKPASS"] = struct{}{}
		dropKeys["SSH_ASKPASS"] = struct{}{}
		dropKeys["GIT_TERMINAL_PROMPT"] = struct{}{}
	}

	env := filterEnvKeys(baseEnv, dropKeys, "WORKSPACE_MCP_GIT_CRED_")
	if prof.isolateGit {
		env = append(env, "GIT_CONFIG_GLOBAL="+os.DevNull)
	}
	if prof.sshCmd != "" {
		env = append(env, "GIT_SSH_COMMAND="+prof.sshCmd)
	}
	if len(activeHTTPSCreds) > 0 && c.askpassPath != "" {
		env = append(env,
			"GIT_TERMINAL_PROMPT=0",
			"GIT_ASKPASS="+c.askpassPath,
			"WORKSPACE_MCP_GIT_CRED_COUNT="+strconv.Itoa(len(activeHTTPSCreds)),
		)
		for i, cred := range activeHTTPSCreds {
			idx := strconv.Itoa(i)
			env = append(env,
				"WORKSPACE_MCP_GIT_CRED_"+idx+"_HOST="+cred.host,
				"WORKSPACE_MCP_GIT_CRED_"+idx+"_USER="+cred.user,
				"WORKSPACE_MCP_GIT_CRED_"+idx+"_TOKEN="+cred.token,
			)
		}
	}
	return env, finalArgs
}

func (c *ControlCredentials) prepareGH(baseEnv []string, args []string) ([]string, []string) {
	if !c.ghConfigured {
		return baseEnv, args
	}
	dropKeys := map[string]struct{}{
		"GH_TOKEN":                {},
		"GITHUB_TOKEN":            {},
		"GH_ENTERPRISE_TOKEN":     {},
		"GITHUB_ENTERPRISE_TOKEN": {},
		"GH_HOST":                 {},
		"GH_REPO":                 {},
		"GH_CONFIG_DIR":           {},
		"GH_PROMPT_DISABLED":      {},
		"GH_NO_UPDATE_NOTIFIER":   {},
	}
	env := filterEnvKeys(baseEnv, dropKeys, "")
	env = append(env,
		"GH_CONFIG_DIR="+c.ghConfigDir,
		"GH_PROMPT_DISABLED=1",
		"GH_NO_UPDATE_NOTIFIER=1",
	)
	if c.ghHost == "" || c.ghHost == "github.com" {
		env = append(env, "GH_TOKEN="+c.ghToken)
	} else {
		env = append(env,
			"GH_HOST="+c.ghHost,
			"GH_ENTERPRISE_TOKEN="+c.ghToken,
		)
	}
	return env, args
}

func (c *ControlCredentials) prepareTea(baseEnv []string, args []string) ([]string, []string) {
	if !c.teaConfigured {
		return baseEnv, args
	}
	dropKeys := map[string]struct{}{
		"XDG_CONFIG_HOME":       {},
		"GITEA_SERVER_URL":      {},
		"GITEA_SERVER_TOKEN":    {},
		"GITEA_SERVER_USER":     {},
		"GITEA_SERVER_PASSWORD": {},
	}
	env := filterEnvKeys(baseEnv, dropKeys, "")
	env = append(env, "XDG_CONFIG_HOME="+c.teaXDGDir)
	return env, args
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

func normalizeHTTPSHost(u *url.URL) string {
	h := strings.ToLower(u.Host)
	if strings.EqualFold(u.Scheme, "https") && strings.HasSuffix(h, ":443") {
		return strings.TrimSuffix(h, ":443")
	}
	if strings.EqualFold(u.Scheme, "http") && strings.HasSuffix(h, ":80") {
		return strings.TrimSuffix(h, ":80")
	}
	return h
}

func filterEnvKeys(env []string, drop map[string]struct{}, dropPrefix string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eqIdx := strings.IndexByte(entry, '=')
		if eqIdx <= 0 {
			continue
		}
		key := entry[:eqIdx]
		if _, skip := drop[key]; skip {
			continue
		}
		if dropPrefix != "" && strings.HasPrefix(key, dropPrefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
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

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func renderTeaConfigYAML(logins []resolvedGiteaLogin) string {
	var b strings.Builder
	b.WriteString("logins:\n")
	for _, l := range logins {
		b.WriteString("- name: ")
		b.WriteString(strconv.Quote(l.name))
		b.WriteByte('\n')
		b.WriteString("  url: ")
		b.WriteString(strconv.Quote(l.rawURL))
		b.WriteByte('\n')
		b.WriteString("  token: ")
		b.WriteString(strconv.Quote(l.token))
		b.WriteByte('\n')
		b.WriteString("  default: ")
		b.WriteString(strconv.FormatBool(l.isDef))
		b.WriteByte('\n')
		if l.sshHost != "" {
			b.WriteString("  ssh_host: ")
			b.WriteString(strconv.Quote(l.sshHost))
			b.WriteByte('\n')
		}
		if l.user != "" {
			b.WriteString("  user: ")
			b.WriteString(strconv.Quote(l.user))
			b.WriteByte('\n')
		}
		if l.insecure {
			b.WriteString("  insecure: true\n")
		}
	}
	return b.String()
}

// gitAskpassScript is a static POSIX /bin/sh helper with zero embedded secrets.
// Git invokes it with a prompt such as:
//
//	"Username for 'https://github.com': "
//	"Password for 'https://x-access-token@github.com': "
//
// The script extracts the host[:port], matches it against WORKSPACE_MCP_GIT_CRED_<i>_HOST,
// and emits the matching user or token only for explicitly configured hosts.
const gitAskpassScript = `#!/bin/sh
set -eu
prompt="${1:-}"
sq="'"
url_part="${prompt#*"$sq"}"
if [ "$url_part" = "$prompt" ]; then
  exit 1
fi
url_part="${url_part%%"$sq"*}"
host_part="${url_part#*://}"
host_part="${host_part%%/*}"
host_part="${host_part#*@}"
host_lower="$(printf '%s' "$host_part" | tr '[:upper:]' '[:lower:]')"

count="${WORKSPACE_MCP_GIT_CRED_COUNT:-0}"
i=0
while [ "$i" -lt "$count" ]; do
  eval "h=\${WORKSPACE_MCP_GIT_CRED_${i}_HOST:-}"
  if [ "$h" = "$host_lower" ]; then
    case "$prompt" in
      Username*|username*)
        eval "printf '%s\n' \"\${WORKSPACE_MCP_GIT_CRED_${i}_USER:-}\""
        exit 0
        ;;
      Password*|password*)
        eval "printf '%s\n' \"\${WORKSPACE_MCP_GIT_CRED_${i}_TOKEN:-}\""
        exit 0
        ;;
    esac
  fi
  i=$((i + 1))
done
exit 1
`

func buildGitSSHCmd(sshKeyPath, sshKnownHosts, strictMode string) string {
	if strings.TrimSpace(sshKeyPath) == "" {
		return ""
	}
	mode := strings.ToLower(strings.TrimSpace(strictMode))
	if mode == "" {
		mode = "accept-new"
	}
	parts := []string{
		"ssh",
		"-i", shellSingleQuote(sshKeyPath),
		"-o", "IdentitiesOnly=yes",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=" + mode,
	}
	if strings.TrimSpace(sshKnownHosts) != "" {
		parts = append(parts, "-o", "UserKnownHostsFile="+shellSingleQuote(sshKnownHosts))
	}
	return strings.Join(parts, " ")
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// extractHostFromProjectID returns the lowercased <host> segment of a canonical "<host>/<owner>/<repo>" ID.
func extractHostFromProjectID(projectID string) string {
	p := strings.TrimSpace(projectID)
	if idx := strings.IndexByte(p, '/'); idx > 0 {
		return strings.ToLower(strings.TrimSpace(p[:idx]))
	}
	return strings.ToLower(p)
}

// extractGitHost extracts the target Git host (preserving non-default host:port when present in cloneURL)
// with fallback to the canonical projectID "<host>/<owner>/<repo>".
func extractGitHost(cloneURL, projectID string) string {
	raw := strings.TrimSpace(cloneURL)
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && strings.TrimSpace(u.Host) != "" {
			return normalizeHTTPSHost(u)
		}
	} else if colonIdx := strings.IndexByte(raw, ':'); colonIdx > 0 {
		// SCP-like SSH syntax: [user@]host:owner/repo.git
		prefix := raw[:colonIdx]
		if atIdx := strings.LastIndexByte(prefix, '@'); atIdx >= 0 {
			prefix = prefix[atIdx+1:]
		}
		if h := strings.ToLower(strings.TrimSpace(prefix)); h != "" && !strings.ContainsAny(h, "/\\") {
			return h
		}
	}
	return extractHostFromProjectID(projectID)
}

// GiteaLoginNameForHost returns the configured Gitea login name matching expectedHost,
// preferring the default login when multiple entries share the same host.
func (c *ControlCredentials) GiteaLoginNameForHost(expectedHost string) (string, bool) {
	wantHost, _, wantHasPort := splitForgeHostPort(expectedHost)
	if wantHost == "" || c == nil || len(c.giteaLogins) == 0 {
		return "", false
	}
	var matched string
	for _, login := range c.giteaLogins {
		//Why: NewControlCredentials populates login.sshHost with a port-less hostname, so only
		// consult sshHost when expectedHost is port-less; otherwise an explicit project port
		// (e.g. git.lab.local:3001) could match a login configured for another port (:3000).
		hostMatched := forgeHostMatches(expectedHost, login.host)
		if !hostMatched && !wantHasPort {
			hostMatched = forgeHostMatches(expectedHost, login.sshHost)
		}
		if hostMatched {
			if login.isDef {
				return login.name, true
			}
			if matched == "" {
				matched = login.name
			}
		}
	}
	if matched != "" {
		return matched, true
	}
	return "", false
}

// GiteaLoginMatchesHost reports whether loginName resolves to expectedHost using configured
// Gitea logins (or direct hostname equality when no Gitea logins are configured).
func (c *ControlCredentials) GiteaLoginMatchesHost(loginName, expectedHost string) bool {
	want := strings.ToLower(strings.TrimSpace(expectedHost))
	got := strings.ToLower(strings.TrimSpace(loginName))
	if want == "" || got == "" {
		return false
	}
	if c != nil && len(c.giteaLogins) > 0 {
		for _, login := range c.giteaLogins {
			if strings.EqualFold(login.name, got) {
				return strings.EqualFold(login.sshHost, want) || strings.EqualFold(login.host, want)
			}
		}
		return false
	}
	return got == want
}

// resolveOriginHostPort extracts the host (including non-default :port when present)
// from a repository's [remote "origin"] url in .git/config without invoking git.
func resolveOriginHostPort(repoRoot string) string {
	originHost, _, _ := resolveRepoRemoteHosts(repoRoot)
	return originHost
}

// resolveGitCredentialHost determines whether control-plane Git credentials may be
// attached for a repository command and returns the target host when allowed.
// Why: Scoping credentials solely by [remote "origin"] url (or falling back to the
// project host on parse error) lets a compromised DevContainer write an untrusted
// pushurl or extra remote in .git/config and exfiltrate the global SSH key on push.
// Fail closed unless every configured remote url/pushurl (and any explicit remote URL
// in args) parses cleanly, is trusted, and maps to the same credential profile.
func resolveGitCredentialHost(workDir, project string, args []string, creds *ControlCredentials) (string, bool) {
	originHost, remoteHosts, remoteURLs, hasUnparseable := resolveRepoRemotes(workDir)
	if hasUnparseable {
		return "", false
	}

	allHosts := append([]string(nil), remoteHosts...)
	argURLs, argUnparseable := extractGitArgRemoteURLs(args)
	if argUnparseable {
		return "", false
	}
	for _, rawURL := range argURLs {
		h := extractGitRemoteHostPort(rawURL)
		if h == "" {
			return "", false
		}
		allHosts = append(allHosts, h)
	}

	if len(allHosts) == 0 {
		return extractHostFromProjectID(project), true
	}

	//Why: Host-only credential scoping still allows a repo-scoped client with RW access to
	// .git/config to add a remote pointing to another repository on the same trusted host
	// (e.g. github.com/other-org/other-repo) or downgrade transport to plaintext http://.
	// Require every configured remote URL/pushurl and explicit arg URL to match the canonical
	// project host + owner/repo and transport policy before attaching control-plane credentials.
	if expectedHost, expectedOwner, expectedRepo, splitErr := splitHostOwnerRepo(project); splitErr == nil {
		expectedHost = strings.ToLower(expectedHost)
		expectedSlug := strings.ToLower(expectedOwner + "/" + expectedRepo)
		policy := buildProjectGitScopePolicy(expectedHost, creds)
		allURLs := append(append([]string(nil), remoteURLs...), argURLs...)
		for _, rawURL := range allURLs {
			if err := validateGitRemoteURLMatchesProject(rawURL, project, expectedHost, expectedSlug, policy); err != nil {
				return "", false
			}
		}
	}

	selectedHost := originHost
	if selectedHost == "" {
		selectedHost = allHosts[0]
	}
	if creds == nil {
		return selectedHost, true
	}

	var baseline resolvedGitProfile
	hasBaseline := false
	for _, h := range allHosts {
		if !creds.isHostTrustedForGit(h) {
			return "", false
		}
		prof := creds.resolveGitProfile(h)
		if !hasBaseline {
			baseline = prof
			hasBaseline = true
		} else if prof != baseline {
			return "", false
		}
	}
	return selectedHost, true
}

func (c *ControlCredentials) isHostTrustedForGit(targetHost string) bool {
	if c == nil {
		return false
	}
	h := strings.ToLower(strings.TrimSpace(targetHost))
	if h == "" {
		return false
	}
	hostOnly := hostWithoutPort(h)
	if len(c.gitHostProfiles) > 0 {
		if _, ok := c.gitHostProfiles[h]; ok {
			return true
		}
		if hostOnly != h {
			if _, ok := c.gitHostProfiles[hostOnly]; ok {
				return true
			}
		}
	}
	return c.isTrustedGlobalHost(h, hostOnly)
}

// resolveRepoRemoteHosts inspects the repository git config set for workDir (using the
// same discovery and scanner as security.ValidateRepoGitConfig) and collects every
// [remote ...] url and pushurl host. Sets hasUnparseable=true on any config read/parse
// error or unparseable remote URL.
func resolveRepoRemoteHosts(workDir string) (originHost string, hosts []string, hasUnparseable bool) {
	originHost, hosts, _, hasUnparseable = resolveRepoRemotes(workDir)
	return originHost, hosts, hasUnparseable
}

func resolveRepoRemotes(workDir string) (originHost string, hosts []string, rawURLs []string, hasUnparseable bool) {
	if strings.TrimSpace(workDir) == "" {
		return "", nil, nil, false
	}
	entries, err := security.ExtractRepoRemoteURLs(workDir)
	if err != nil {
		return "", nil, nil, true
	}
	for _, entry := range entries {
		host := extractGitRemoteHostPort(entry.Value)
		if host == "" {
			return "", nil, nil, true
		}
		hosts = append(hosts, host)
		rawURLs = append(rawURLs, entry.Value)
		if entry.RemoteName == "origin" && entry.Key == "url" && originHost == "" {
			originHost = host
		}
	}
	return originHost, hosts, rawURLs, false
}

func extractGitRemoteHostPort(rawURL string) string {
	cleaned := strings.TrimSpace(rawURL)
	if cleaned == "" {
		return ""
	}
	if strings.Contains(cleaned, "://") {
		u, err := url.Parse(cleaned)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			return ""
		}
		return strings.ToLower(strings.TrimSpace(u.Host))
	}
	colonIdx := strings.IndexByte(cleaned, ':')
	slashIdx := strings.IndexByte(cleaned, '/')
	if colonIdx > 0 && (slashIdx < 0 || colonIdx < slashIdx) {
		hostPart := cleaned[:colonIdx]
		if _, rest, hasAt := strings.Cut(hostPart, "@"); hasAt {
			hostPart = rest
		}
		hostPart = strings.TrimSpace(hostPart)
		if hostPart != "" && !strings.HasPrefix(hostPart, "-") && !strings.ContainsAny(hostPart, " \t") {
			return strings.ToLower(hostPart)
		}
	}
	return ""
}

func isGitRemoteArgSubcommand(subcmd string) bool {
	switch subcmd {
	case "fetch", "pull", "push", "ls-remote", "clone", "remote", "submodule", "archive", "lfs", "subtree", "request-pull", "send-email":
		return true
	default:
		return false
	}
}

func gitRemoteNonURLOption(flag string) bool {
	switch flag {
	case "-m", "--message", "-F", "--file", "-o", "--push-option":
		return true
	default:
		return false
	}
}

func extractGitArgRemoteURLs(args []string) ([]string, bool) {
	//Why: Only remote-capable git subcommands accept remote URL arguments.
	// Scanning every argument of local subcommands (e.g. `git commit -m "see https://..."`
	// or `foo::bar`) causes false positives that suppress control-plane git identity
	// and SSH config for ordinary commits/tags/merges.
	subcmd, subcmdIdx := findGitSubcommand(args)
	if !isGitRemoteArgSubcommand(subcmd) || subcmdIdx < 0 {
		return nil, false
	}
	var urls []string
	afterDoubleDash := false
	subArgs := args[subcmdIdx+1:]
	for i := 0; i < len(subArgs); i++ {
		candidate := strings.TrimSpace(subArgs[i])
		if candidate == "" {
			continue
		}
		if !afterDoubleDash && candidate == "--" {
			afterDoubleDash = true
			continue
		}
		// Inspect attached option values such as --repo=ssh://attacker.example/repo.git
		// so explicit remote URLs cannot hide inside long flags.
		if !afterDoubleDash && strings.HasPrefix(candidate, "-") {
			optName, optVal, hasEq := strings.Cut(candidate, "=")
			if !hasEq {
				if gitRemoteNonURLOption(optName) {
					i++
				}
				continue
			}
			if gitRemoteNonURLOption(optName) {
				continue
			}
			candidate = strings.TrimSpace(optVal)
			if candidate == "" {
				continue
			}
		}
		if strings.Contains(candidate, "::") {
			return nil, true
		}
		if strings.Contains(candidate, "://") {
			urls = append(urls, candidate)
			continue
		}
		// SCP-style remote URL passed directly to git push/fetch/ls-remote, with or without
		// an explicit user prefix (e.g. git@host:org/repo.git or host.example:org/repo.git).
		colonIdx := strings.IndexByte(candidate, ':')
		slashIdx := strings.IndexByte(candidate, '/')
		if colonIdx > 0 && (slashIdx < 0 || colonIdx < slashIdx) {
			hostPart := candidate[:colonIdx]
			pathPart := candidate[colonIdx+1:]
			if pathPart != "" &&
				!strings.HasPrefix(hostPart, "-") &&
				!strings.HasPrefix(hostPart, "+") &&
				!strings.ContainsAny(hostPart, " \t") &&
				(strings.Contains(hostPart, "@") || strings.Contains(hostPart, ".") ||
					strings.EqualFold(hostPart, "localhost") || strings.HasPrefix(hostPart, "[")) {
				urls = append(urls, candidate)
			}
		}
	}
	return urls, false
}
