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
type ControlCredentials struct {
	gitUserName  string
	gitUserEmail string
	gitSSHCmd    string
	isolateGit   bool

	ghConfigured bool
	ghHost       string
	ghToken      string
	ghConfigDir  string

	teaConfigured bool
	teaXDGDir     string

	httpsCreds      []gitHTTPSCred
	insecureGitURLs []string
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
	}

	sshKeyPath := strings.TrimSpace(cfg.Git.SSHKeyPath)
	sshKnownHosts := strings.TrimSpace(cfg.Git.SSHKnownHostsPath)
	if sshKeyPath != "" {
		if err := verifyReadableFile(sshKeyPath, "credentials.git.ssh_key_path"); err != nil {
			return nil, err
		}
		if sshKnownHosts != "" {
			if err := verifyReadableFile(sshKnownHosts, "credentials.git.ssh_known_hosts_path"); err != nil {
				return nil, err
			}
		}
		strictMode := strings.ToLower(strings.TrimSpace(cfg.Git.SSHStrictHostKeyChecking))
		if strictMode == "" {
			strictMode = "accept-new"
		}
		parts := []string{
			"ssh",
			"-i", shellSingleQuote(sshKeyPath),
			"-o", "IdentitiesOnly=yes",
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=" + strictMode,
		}
		if sshKnownHosts != "" {
			parts = append(parts, "-o", "UserKnownHostsFile="+shellSingleQuote(sshKnownHosts))
		}
		cc.gitSSHCmd = strings.Join(parts, " ")
	}
	if cc.gitUserName != "" || cc.gitUserEmail != "" || cc.gitSSHCmd != "" {
		cc.isolateGit = true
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
			if login.insecure {
				if _, seen := seenInsecure[login.rawURL]; !seen {
					seenInsecure[login.rawURL] = struct{}{}
					cc.insecureGitURLs = append(cc.insecureGitURLs, login.rawURL)
				}
			}
		}
		cc.teaConfigured = true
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
	if !cc.isolateGit && !cc.ghConfigured && !cc.teaConfigured {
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
	return map[string]any{
		"configured":        true,
		"git_identity":      c.gitUserName != "" || c.gitUserEmail != "",
		"git_ssh_key":       c.gitSSHCmd != "",
		"github_configured": c.ghConfigured,
		"github_host":       c.ghHost,
		"gitea_configured":  c.teaConfigured,
		"https_hosts_count": len(c.httpsCreds),
	}
}

// PrepareCommand augments baseEnv (already filtered by OutputProcessor.FilterEnv) and CLI args
// with isolated startup credentials for the given control-plane CLI ("git", "gh", or "tea").
func (c *ControlCredentials) PrepareCommand(cli string, baseEnv []string, args []string) ([]string, []string) {
	if c == nil {
		return baseEnv, args
	}
	switch cli {
	case "git":
		return c.prepareGit(baseEnv, args)
	case "gh":
		return c.prepareGH(baseEnv, args)
	case "tea":
		return c.prepareTea(baseEnv, args)
	default:
		return baseEnv, args
	}
}

func (c *ControlCredentials) prepareGit(baseEnv []string, args []string) ([]string, []string) {
	if !c.isolateGit && len(c.httpsCreds) == 0 {
		return baseEnv, args
	}

	var prefixArgs []string
	if c.gitUserName != "" {
		prefixArgs = append(prefixArgs, "-c", "user.name="+c.gitUserName)
	}
	if c.gitUserEmail != "" {
		prefixArgs = append(prefixArgs, "-c", "user.email="+c.gitUserEmail)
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
	if c.isolateGit {
		dropKeys["GIT_CONFIG_GLOBAL"] = struct{}{}
	}
	if c.gitSSHCmd != "" {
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
	if c.isolateGit {
		env = append(env, "GIT_CONFIG_GLOBAL="+os.DevNull)
	}
	if c.gitSSHCmd != "" {
		env = append(env, "GIT_SSH_COMMAND="+c.gitSSHCmd)
	}
	if len(c.httpsCreds) > 0 && c.askpassPath != "" {
		env = append(env,
			"GIT_TERMINAL_PROMPT=0",
			"GIT_ASKPASS="+c.askpassPath,
			"WORKSPACE_MCP_GIT_CRED_COUNT="+strconv.Itoa(len(c.httpsCreds)),
		)
		for i, cred := range c.httpsCreds {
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
