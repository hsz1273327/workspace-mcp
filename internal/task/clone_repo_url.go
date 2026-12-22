package task

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

var builtinProviderHosts = map[string]string{
	"github":    "github.com",
	"gh":        "github.com",
	"gitlab":    "gitlab.com",
	"gl":        "gitlab.com",
	"bitbucket": "bitbucket.org",
	"bb":        "bitbucket.org",
	"codeberg":  "codeberg.org",
	"gitea":     "gitea.com",
}

var builtinCloneHosts = map[string]struct{}{
	"github.com":    {},
	"gitlab.com":    {},
	"bitbucket.org": {},
	"codeberg.org":  {},
	"gitea.com":     {},
}

type cloneHostPolicy struct {
	allowed       map[string]struct{}
	insecure      map[string]struct{}
	allowLoopback bool
}

func newCloneHostSet(includeLoopback bool, extra ...string) map[string]struct{} {
	set := make(map[string]struct{}, len(builtinCloneHosts)+len(extra)+3)
	for host := range builtinCloneHosts {
		set[host] = struct{}{}
	}
	if includeLoopback {
		for _, host := range []string{"localhost", "127.0.0.1", "::1"} {
			set[host] = struct{}{}
		}
	}
	for _, host := range extra {
		addCloneHostVariants(set, host)
	}
	return set
}

func mapCloneHostSetKeys(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for host := range set {
		out = append(out, host)
	}
	return out
}

func addCloneHostVariants(set map[string]struct{}, raw string) {
	if set == nil {
		return
	}
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return
	}
	if strings.Contains(trimmed, "://") {
		if u, err := url.Parse(trimmed); err == nil && strings.TrimSpace(u.Host) != "" {
			trimmed = strings.ToLower(strings.TrimSpace(u.Host))
		}
	}
	full, hostOnly := splitHostVariants(trimmed)
	// Preserve explicit host:port entries verbatim without widening them to all ports on hostOnly.
	if full != "" {
		set[full] = struct{}{}
	} else if hostOnly != "" {
		set[hostOnly] = struct{}{}
	}
}

func splitHostVariants(raw string) (full, hostOnly string) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", ""
	}
	if strings.HasPrefix(h, "[") {
		if end := strings.IndexByte(h, ']'); end > 0 {
			ip := h[1:end]
			if rest := h[end+1:]; strings.HasPrefix(rest, ":") && len(rest) > 1 {
				return h, ip
			}
			return ip, ip
		}
	}
	if host, _, err := net.SplitHostPort(h); err == nil && host != "" {
		return h, strings.Trim(host, "[]")
	}
	if net.ParseIP(h) != nil {
		return h, strings.Trim(h, "[]")
	}
	return h, strings.Trim(h, "[]")
}

func hostWithoutPort(raw string) string {
	_, hostOnly := splitHostVariants(raw)
	return hostOnly
}

func isLoopbackCloneHost(host string) bool {
	h := strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func newCloneHostPolicy(allowedHosts, insecureHosts []string, allowLoopback bool) cloneHostPolicy {
	allowed := newCloneHostSet(allowLoopback, allowedHosts...)
	insecure := make(map[string]struct{}, len(insecureHosts))
	for _, host := range insecureHosts {
		addCloneHostVariants(insecure, host)
	}
	return cloneHostPolicy{allowed: allowed, insecure: insecure, allowLoopback: allowLoopback}
}

func cloneHostPolicyFromOptions(opts CloneRepoOptions) cloneHostPolicy {
	allowed := make([]string, 0, len(opts.AllowedCloneHosts)+len(opts.DerivedCloneHosts)+len(opts.HostAliases))
	allowed = append(allowed, opts.AllowedCloneHosts...)
	allowed = append(allowed, opts.DerivedCloneHosts...)
	for _, target := range opts.HostAliases {
		allowed = append(allowed, target)
	}
	insecure := append([]string(nil), opts.InsecureCloneHosts...)
	// Only auto-allow loopback hosts when no explicit allowed_clone_hosts allowlist is configured.
	allowLoopback := len(opts.AllowedCloneHosts) == 0
	return newCloneHostPolicy(allowed, insecure, allowLoopback)
}

func (p cloneHostPolicy) isAllowed(host, fullHost string) bool {
	if p.allowLoopback && isLoopbackCloneHost(host) {
		return true
	}
	if p.allowed != nil {
		full, hostOnly := splitHostVariants(fullHost)
		if full != "" {
			if _, ok := p.allowed[full]; ok {
				return true
			}
		}
		if hostOnly != "" {
			if _, ok := p.allowed[hostOnly]; ok {
				return true
			}
		}
		h := strings.ToLower(strings.TrimSpace(host))
		if _, ok := p.allowed[h]; ok {
			return true
		}
	}
	return false
}

func (p cloneHostPolicy) isInsecure(host, fullHost string) bool {
	if p.allowLoopback && isLoopbackCloneHost(host) {
		return true
	}
	if p.insecure == nil {
		return false
	}
	full, hostOnly := splitHostVariants(fullHost)
	if full != "" {
		if _, ok := p.insecure[full]; ok {
			return true
		}
	}
	if hostOnly != "" {
		if _, ok := p.insecure[hostOnly]; ok {
			return true
		}
	}
	_, hostOnly = splitHostVariants(host)
	if hostOnly != "" {
		if _, ok := p.insecure[hostOnly]; ok {
			return true
		}
	}
	return false
}

// CloneHostsFromConfig derives allowed and insecure clone host lists from credentials config
// so pre-resolution callers (MCP server/review/audit) enforce the same policy as Manager.
func CloneHostsFromConfig(cfg config.CredentialsConfig) (allowed, insecure []string) {
	allowedSet := make(map[string]struct{})
	insecureSet := make(map[string]struct{})
	addAllowed := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		full, hostOnly := splitHostVariants(trimmed)
		// Preserve explicit host:port entries verbatim without widening them to all ports on hostOnly.
		if full != "" {
			allowedSet[full] = struct{}{}
		} else if hostOnly != "" {
			allowedSet[hostOnly] = struct{}{}
		}
	}
	addInsecure := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		if strings.Contains(trimmed, "://") {
			if u, err := url.Parse(trimmed); err == nil && strings.TrimSpace(u.Host) != "" {
				trimmed = strings.ToLower(strings.TrimSpace(u.Host))
			}
		}
		full, hostOnly := splitHostVariants(trimmed)
		if full != "" {
			allowedSet[full] = struct{}{}
			insecureSet[full] = struct{}{}
		} else if hostOnly != "" {
			allowedSet[hostOnly] = struct{}{}
			insecureSet[hostOnly] = struct{}{}
		}
	}
	if gh := strings.TrimSpace(cfg.GitHub.Host); gh != "" {
		addAllowed(gh)
	}
	for host := range cfg.Git.Hosts {
		addAllowed(host)
	}
	for _, raw := range cfg.Git.InsecureURLs {
		addInsecure(raw)
	}
	for _, gitea := range cfg.Gitea {
		rawURL := strings.TrimSpace(gitea.URL)
		if rawURL == "" {
			continue
		}
		if u, err := url.Parse(rawURL); err == nil && strings.TrimSpace(u.Host) != "" {
			addAllowed(u.Host)
			if gitea.Insecure {
				addInsecure(rawURL)
			}
		}
	}
	for host := range allowedSet {
		allowed = append(allowed, host)
	}
	for host := range insecureSet {
		insecure = append(insecure, host)
	}
	sort.Strings(allowed)
	sort.Strings(insecure)
	return allowed, insecure
}

func resolveCloneTarget(opts CloneRepoOptions) (cloneURL, projectID string, err error) {
	policy := cloneHostPolicyFromOptions(opts)
	trimmedURL := strings.TrimSpace(opts.URL)
	if trimmedURL != "" {
		_, _, _, proj, parseErr := parseCanonicalCloneURLWithPolicy(trimmedURL, policy)
		if parseErr != nil {
			return "", "", parseErr
		}
		return trimmedURL, proj, nil
	}

	owner := strings.TrimSpace(opts.Owner)
	repo := strings.TrimSuffix(strings.TrimSpace(opts.Repo), ".git")
	if !isValidRepoSegment(owner) || strings.HasPrefix(owner, "-") {
		return "", "", fmt.Errorf("invalid owner %q", opts.Owner)
	}
	if !isValidRepoSegment(repo) || strings.HasPrefix(repo, "-") {
		return "", "", fmt.Errorf("invalid repo %q", opts.Repo)
	}

	hostSpec := strings.ToLower(strings.TrimSpace(opts.Host))
	if provider := strings.ToLower(strings.TrimSpace(opts.Provider)); provider != "" {
		resolvedHost, ok := resolveProviderHost(provider, opts.HostAliases)
		if !ok {
			return "", "", fmt.Errorf("unknown provider %q (use github, gitlab, bitbucket, codeberg, a configured workspace.host_aliases key, or explicit host)", opts.Provider)
		}
		hostSpec = strings.ToLower(resolvedHost)
	}
	if hostSpec == "" {
		return "", "", errors.New("either url or (provider/host + owner + repo) is required")
	}
	if strings.HasPrefix(hostSpec, "-") || hasASCIIControl(hostSpec) || strings.ContainsAny(hostSpec, "/\\ \t") || strings.Contains(hostSpec, "://") {
		return "", "", fmt.Errorf("invalid host %q", hostSpec)
	}

	canonicalHost := hostSpec
	if h, _, splitErr := net.SplitHostPort(hostSpec); splitErr == nil {
		canonicalHost = h
	}
	if canonicalHost == "" || canonicalHost == "." || canonicalHost == ".." ||
		isReservedWorkspaceSegment(canonicalHost) || strings.HasPrefix(canonicalHost, "-") {
		return "", "", fmt.Errorf("invalid host %q", hostSpec)
	}

	proto := strings.ToLower(strings.TrimSpace(opts.Protocol))
	if proto == "" {
		proto = "https"
	}
	switch proto {
	case "https":
		cloneURL = fmt.Sprintf("https://%s/%s/%s.git", hostSpec, owner, repo)
	case "ssh":
		cloneURL = fmt.Sprintf("ssh://git@%s/%s/%s.git", hostSpec, owner, repo)
	default:
		return "", "", fmt.Errorf("unsupported protocol %q (must be https or ssh)", opts.Protocol)
	}

	// Re-validate synthesized URL through the canonical parser to keep invariants uniform.
	_, _, _, proj, parseErr := parseCanonicalCloneURLWithPolicy(cloneURL, policy)
	if parseErr != nil {
		return "", "", parseErr
	}
	return cloneURL, proj, nil
}

func resolveProviderHost(provider string, customAliases map[string]string) (string, bool) {
	for k, v := range customAliases {
		if strings.EqualFold(strings.TrimSpace(k), provider) {
			trimmed := strings.TrimSpace(v)
			if trimmed != "" {
				return trimmed, true
			}
		}
	}
	if host, ok := builtinProviderHosts[provider]; ok {
		return host, true
	}
	return "", false
}

// parseCanonicalCloneURL validates rawURL using the default built-in/loopback clone host policy.
func parseCanonicalCloneURL(rawURL string) (host, owner, repo, projectID string, err error) {
	return parseCanonicalCloneURLWithPolicy(rawURL, newCloneHostPolicy(nil, nil, true))
}

// parseCanonicalCloneURLWithPolicy validates rawURL (supporting https://, http://, ssh://, and SCP-style
// user@host:owner/repo.git) and extracts the canonical <host>/<owner>/<repo> segments while enforcing
// plaintext-http and outbound host allowlist policy.
func parseCanonicalCloneURLWithPolicy(rawURL string, policy cloneHostPolicy) (host, owner, repo, projectID string, err error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", "", "", "", errors.New("repository url cannot be empty")
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", "", "", "", errors.New("repository url cannot start with '-'")
	}
	if hasASCIIControl(trimmed) || strings.ContainsAny(trimmed, " \t\\") {
		return "", "", "", "", errors.New("repository url contains invalid whitespace or control characters")
	}

	var pathPart string
	scheme := ""
	fullHost := ""
	if strings.Contains(trimmed, "://") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil {
			return "", "", "", "", fmt.Errorf("invalid repository url: %w", parseErr)
		}
		scheme = strings.ToLower(u.Scheme)
		switch scheme {
		case "https", "http":
			if u.User != nil {
				return "", "", "", "", errors.New("embedded credentials are not allowed in http/https repository urls")
			}
		case "ssh":
			if u.User != nil {
				if _, hasPass := u.User.Password(); hasPass {
					return "", "", "", "", errors.New("embedded passwords are not allowed in ssh repository urls")
				}
				username := u.User.Username()
				if strings.HasPrefix(username, "-") || hasASCIIControl(username) {
					return "", "", "", "", fmt.Errorf("invalid repository user %q", username)
				}
			}
		default:
			return "", "", "", "", fmt.Errorf("unsupported repository url scheme %q (only https, http, ssh, or SCP-style git@host:owner/repo are allowed)", u.Scheme)
		}
		fullHost = strings.ToLower(strings.TrimSpace(u.Host))
		host = strings.ToLower(strings.TrimSpace(u.Hostname()))
		pathPart = u.Path
	} else {
		// SCP-style syntax: user@host:owner/repo[.git]
		colonIdx := strings.IndexByte(trimmed, ':')
		if colonIdx <= 0 {
			return "", "", "", "", errors.New("repository url must use https://, ssh://, or user@host:owner/repo syntax")
		}
		hostSpec := trimmed[:colonIdx]
		atIdx := strings.LastIndexByte(hostSpec, '@')
		if atIdx <= 0 {
			return "", "", "", "", errors.New("SCP-style repository url must include user@host:owner/repo")
		}
		userPart := strings.TrimSpace(hostSpec[:atIdx])
		if userPart == "" || strings.HasPrefix(userPart, "-") || hasASCIIControl(userPart) || strings.ContainsAny(userPart, ":/\\") {
			return "", "", "", "", fmt.Errorf("invalid repository user %q", userPart)
		}
		host = strings.ToLower(strings.TrimSpace(hostSpec[atIdx+1:]))
		fullHost = host
		pathPart = trimmed[colonIdx+1:]
	}

	if host == "" || host == "." || host == ".." ||
		isReservedWorkspaceSegment(host) ||
		strings.HasPrefix(host, "-") || hasASCIIControl(host) || strings.ContainsAny(host, "/\\") {
		return "", "", "", "", fmt.Errorf("invalid repository host %q", host)
	}
	if scheme == "http" && !isLoopbackCloneHost(host) && !policy.isInsecure(host, fullHost) {
		return "", "", "", "", fmt.Errorf("plaintext http:// clone URLs are not allowed for host %q (use https://, loopback, or configure credentials.gitea/git insecure host)", host)
	}
	if !policy.isAllowed(host, fullHost) {
		return "", "", "", "", fmt.Errorf("clone host %q is not allowed by allowed_clone_hosts or configured clone hosts", host)
	}

	cleanPath := strings.Trim(pathPart, "/")
	cleanPath = strings.TrimSuffix(cleanPath, ".git")
	segs := strings.Split(cleanPath, "/")
	if len(segs) != 2 {
		return "", "", "", "", fmt.Errorf("repository url path must have exactly <owner>/<repo> segments, got %q", cleanPath)
	}
	owner, repo = segs[0], segs[1]
	if !isValidRepoSegment(owner) || !isValidRepoSegment(repo) {
		return "", "", "", "", fmt.Errorf("invalid owner or repo segment in url %q", rawURL)
	}

	return host, owner, repo, host + "/" + owner + "/" + repo, nil
}

// isReservedWorkspaceSegment reports whether seg (after stripping Windows-ignored
// trailing dots/spaces) matches reserved control directory names.
// Why: Windows path normalization strips trailing dots and spaces from path components
// (consistent with security.HasGitMetadataSegment), so ".git." or ".workspace-mcp-review."
// must be rejected alongside exact ".git" and ".workspace-mcp-review".
func isReservedWorkspaceSegment(seg string) bool {
	trimmed := security.NormalizePathSegment(seg)
	lower := strings.ToLower(trimmed)
	//Why: Reject .clone.lock suffixes alongside control directories so a cloned repository
	// directory can never collide with sibling clone lock or stale-lock reclaim paths.
	return lower == ".git" ||
		lower == ".workspace-mcp-review" ||
		strings.HasSuffix(lower, ".clone.lock") ||
		strings.Contains(lower, ".clone.lock.")
}

func isValidRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	//Why: Reject reserved control-directory names so cloned workspace directories
	// cannot collide with .git metadata or .workspace-mcp-review worktree roots.
	if isReservedWorkspaceSegment(seg) {
		return false
	}
	if hasASCIIControl(seg) {
		return false
	}
	//Why: Reject URL/query/fragment/path metacharacters in owner/repo segments so cloned
	// workspace directory names cannot smuggle query separators or percent-escapes into forge APIs.
	return !strings.ContainsAny(seg, "/\\ \t?#%&;")
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
