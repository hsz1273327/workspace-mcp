package task

import (
	"net/url"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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
