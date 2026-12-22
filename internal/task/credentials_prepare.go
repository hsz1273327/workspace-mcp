package task

import (
	"os"
	"strconv"
	"strings"
)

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
	c.allowedHostsMu.RLock()
	defer c.allowedHostsMu.RUnlock()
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
	if c == nil {
		return
	}
	c.allowedHostsMu.Lock()
	defer c.allowedHostsMu.Unlock()
	if c.allowedHosts == nil {
		c.allowedHosts = newCloneHostSet(false)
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
	if len(c.httpsCreds) > 0 {
		//Why: Always restore GIT_TERMINAL_PROMPT=0 after dropping caller env keys even when
		// host-scoped activeHTTPSCreds is empty, so non-interactive git commands fail fast
		// instead of hanging on a terminal prompt regardless of caller env ordering.
		env = append(env, "GIT_TERMINAL_PROMPT=0")
	}
	if len(activeHTTPSCreds) > 0 && c.askpassPath != "" {
		env = append(env,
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
