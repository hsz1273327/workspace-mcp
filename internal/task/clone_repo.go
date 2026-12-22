package task

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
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

// CloneRepoOptions configures a controlled control-plane git clone operation.
// Callers may specify either URL-free structured fields (Provider/Host + Owner + Repo)
// to avoid MCP host URL filtering, or a full remote URL for backward compatibility.
type CloneRepoOptions struct {
	URL                string
	Provider           string
	Host               string
	Owner              string
	Repo               string
	Protocol           string // "https" (default) or "ssh"
	Branch             string
	Depth              int
	Timeout            time.Duration
	Background         bool
	HostAliases        map[string]string
	AllowedCloneHosts  []string
	DerivedCloneHosts  []string
	InsecureCloneHosts []string
}

// CloneRepoResult captures the outcome of a controlled control-plane git clone operation.
type CloneRepoResult struct {
	Project     string       `json:"project"`
	Alias       string       `json:"alias"`
	WorkDir     string       `json:"work_dir"`
	TaskID      string       `json:"task_id,omitempty"`
	Background  bool         `json:"background,omitempty"`
	Status      string       `json:"status"`
	ExitCode    int          `json:"exit_code"`
	Output      string       `json:"output"`
	Truncated   bool         `json:"truncated"`
	LogPath     string       `json:"log_path,omitempty"`
	DurationMs  int64        `json:"duration_ms"`
	TimedOut    bool         `json:"timed_out"`
	RuntimeMode runtime.Mode `json:"runtime_mode"`
}

// CloneRepo clones a remote Git repository URL into <workspace.root>/<host>/<owner>/<repo>
// on the control plane (always outside DevContainer) without shell interpretation.
func (m *Manager) CloneRepo(ctx context.Context, rawURL, branch string, depth int, timeout time.Duration) (*CloneRepoResult, error) {
	return m.CloneRepoWithOptions(ctx, CloneRepoOptions{
		URL:     rawURL,
		Branch:  branch,
		Depth:   depth,
		Timeout: timeout,
	})
}

// ResolveCloneProjectID resolves the canonical "<host>/<owner>/<repo>" target project ID
// for a clone_repo request without executing git clone.
func ResolveCloneProjectID(opts CloneRepoOptions) (string, error) {
	_, projectID, err := resolveCloneTarget(opts)
	if err != nil {
		return "", err
	}
	return projectID, nil
}

// CloneRepoWithOptions clones a remote Git repository using either structured provider/owner/repo
// parameters (URL-free) or a full URL, synchronously or as a tracked background task.
func (m *Manager) CloneRepoWithOptions(ctx context.Context, opts CloneRepoOptions) (*CloneRepoResult, error) {
	if m != nil {
		if allowed := m.snapshotAllowedCloneHosts(); len(allowed) > 0 {
			opts.AllowedCloneHosts = append(opts.AllowedCloneHosts, allowed...)
		}
		if creds := m.controlCredentials(); creds != nil {
			opts.DerivedCloneHosts = append(opts.DerivedCloneHosts, creds.AllowedGitHosts()...)
			opts.InsecureCloneHosts = append(opts.InsecureCloneHosts, creds.InsecureGitHosts()...)
		}
	}
	cloneURL, projectID, err := resolveCloneTarget(opts)
	if err != nil {
		return nil, err
	}

	if !m.guard.IsProjectAllowed(projectID) {
		return nil, fmt.Errorf("project %q is not in allowed_projects", projectID)
	}

	trimmedBranch := strings.TrimSpace(opts.Branch)
	if trimmedBranch != "" {
		if strings.HasPrefix(trimmedBranch, "-") || hasASCIIControl(trimmedBranch) || strings.ContainsAny(trimmedBranch, " \t") {
			return nil, fmt.Errorf("invalid branch name %q", opts.Branch)
		}
	}
	if opts.Depth < 0 {
		return nil, errors.New("depth cannot be negative")
	}

	targetDir, err := m.guard.Resolve(projectID)
	if err != nil {
		return nil, err
	}
	if mkErr := os.MkdirAll(filepath.Dir(targetDir), 0o755); mkErr != nil {
		return nil, fmt.Errorf("create parent directory for %q: %w", projectID, mkErr)
	}

	// Acquire an atomic per-target lock file before checking existence or cloning
	// to prevent concurrent TOCTOU races targeting the same repository path.
	// Stale locks older than MaxBGTimeout are self-healed automatically.
	lockPath := targetDir + ".clone.lock"
	lockToken, lockErr := acquireCloneLock(lockPath, projectID, m.limits.MaxBGTimeout)
	if lockErr != nil {
		return nil, lockErr
	}
	releaseLock := true
	defer func() {
		if releaseLock {
			releaseCloneLock(lockPath, lockToken)
		}
	}()

	if _, statErr := os.Stat(targetDir); statErr == nil {
		return nil, fmt.Errorf("target repository %q already exists", projectID)
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("check target repository %q: %w", projectID, statErr)
	}

	args := append(security.SafeGitArgs(false), "clone")
	if trimmedBranch != "" {
		args = append(args, "--branch", trimmedBranch)
	}
	if opts.Depth > 0 {
		args = append(args, "--depth", strconv.Itoa(opts.Depth))
	}
	args = append(args, "--", cloneURL, targetDir)

	alias := security.WorkspaceAlias(projectID)
	if opts.Background {
		res, bgErr := m.startCloneBG(projectID, alias, extractGitHost(cloneURL, projectID), targetDir, lockPath, lockToken, args, opts.Timeout)
		if bgErr != nil {
			return nil, bgErr
		}
		releaseLock = false
		return res, nil
	}

	releaseSync, syncErr := m.beginSyncActivity(targetDir)
	if syncErr != nil {
		return nil, syncErr
	}
	defer releaseSync()

	effTimeout := clampTimeout(opts.Timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()
	unregisterCancel := m.registerSyncCancel(cancel)
	defer unregisterCancel()

	taskID := fmt.Sprintf("clone-%d", m.seq.Add(1))
	slog.Debug("cloning repository on control plane",
		"task_id", taskID,
		"project", projectID,
		"alias", alias,
		"target_dir", targetDir,
		"branch", trimmedBranch,
		"depth", opts.Depth,
	)

	creds := m.controlCredentials()
	cmdEnv, finalArgs := creds.PrepareCommandForHost("git", extractGitHost(cloneURL, projectID), m.output.FilterEnv(os.Environ()), args)
	cmdEnv = security.SetEnvPairs(cmdEnv, [][2]string{
		{"GIT_TERMINAL_PROMPT", "0"},
		{"GIT_PAGER", "cat"},
		{"GIT_EDITOR", "false"},
	})
	cmd := exec.CommandContext(execCtx, "git", finalArgs...)
	cmd.Dir = m.guard.Root()
	cmd.Env = cmdEnv
	execID := fmt.Sprintf("%s-%d", taskID, time.Now().UnixNano())

	procutil.ConfigureManagedProcessGroup(cmd)
	attachDirectTaskRunTag(cmd, execID)
	buf := m.newSyncOutputBuffer(taskID, creds)
	cmd.Stdout = buf
	cmd.Stderr = buf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, "git")
			missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, err)
			m.NotifyMissingTool("clone_repo", projectID, missing, missingErr)
			return nil, missingErr
		}
		return nil, fmt.Errorf("start git clone: %w", err)
	}

	waitErr, timedOut := waitForCommandContext(execCtx, cmd, func() {
		procutil.KillTaggedProcesses(taskRunIDEnv, execID, syscall.SIGKILL)
	})
	procutil.KillTaggedProcesses(taskRunIDEnv, execID, syscall.SIGKILL)

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	if exitCode != 0 || timedOut {
		_ = os.RemoveAll(targetDir)
	}

	inline, truncated, logPath, procErr := m.finalizeSyncOutput(taskID, buf)
	if procErr != nil {
		return nil, procErr
	}
	inline = security.CleanTerminalOutput(inline)

	if exitCode == 127 && !timedOut {
		now := time.Now()
		m.dispatchNotification(notify.TaskCompletionEvent{
			TaskID:     taskID,
			Project:    projectID,
			WorkDir:    targetDir,
			Command:    "git clone",
			Status:     string(BGStatusFailed),
			ExitCode:   exitCode,
			StartedAt:  start,
			FinishedAt: now,
			LogPath:    logPath,
			OutputTail: inline,
		})
	}

	slog.Debug("repository clone finished",
		"task_id", taskID,
		"project", projectID,
		"exit_code", exitCode,
		"timed_out", timedOut,
		"duration_ms", duration.Milliseconds(),
	)

	status := string(BGStatusCompleted)
	if timedOut {
		status = "timed_out"
	} else if exitCode != 0 {
		status = string(BGStatusFailed)
	}

	return &CloneRepoResult{
		Project:     projectID,
		Alias:       alias,
		WorkDir:     targetDir,
		Status:      status,
		ExitCode:    exitCode,
		Output:      inline,
		Truncated:   truncated,
		LogPath:     logPath,
		DurationMs:  duration.Milliseconds(),
		TimedOut:    timedOut,
		RuntimeMode: runtime.ModeDirect,
	}, nil
}

// cloneLockFileMu serializes in-process lock file inspection, stale-lock reclamation,
// and owner-checked release so concurrent CloneRepo calls cannot race between Stat and Rename.
var cloneLockFileMu sync.Mutex

func newCloneLockToken() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("pid-%d-%d", os.Getpid(), time.Now().UnixNano())
}

func acquireCloneLock(lockPath, projectID string, staleAfter time.Duration) (string, error) {
	cloneLockFileMu.Lock()
	defer cloneLockFileMu.Unlock()

	token := newCloneLockToken()
	createLock := func() error {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, writeErr := f.WriteString(token); writeErr != nil {
			_ = f.Close()
			_ = os.Remove(lockPath)
			return writeErr
		}
		return f.Close()
	}

	err := createLock()
	if err == nil {
		return token, nil
	}
	if !os.IsExist(err) {
		return "", fmt.Errorf("acquire clone lock for %q: %w", projectID, err)
	}

	// Lock already exists: check if it is stale (e.g. left behind by a crashed process)
	// or was just removed by a finishing clone, and retry atomically once.
	if staleAfter > 0 {
		//Why: Use os.Lstat and require a regular file before stale-lock reclamation so a
		// sibling repository directory or symlink can never be renamed or removed.
		info, statErr := os.Lstat(lockPath)
		if os.IsNotExist(statErr) {
			if retryErr := createLock(); retryErr == nil {
				return token, nil
			} else if !os.IsExist(retryErr) {
				return "", fmt.Errorf("acquire clone lock for %q: %w", projectID, retryErr)
			}
			return "", fmt.Errorf("a clone for %q is already in progress", projectID)
		}
		if statErr == nil && !info.Mode().IsRegular() {
			return "", fmt.Errorf("clone lock path %q is not a regular file", lockPath)
		}
		if statErr == nil {
			age := time.Since(info.ModTime())
			if age > staleAfter {
				// Serialize stale-lock takeover across separate processes using an atomic
				// claim directory, then re-verify staleness before renaming the lock file.
				claimDir := lockPath + ".claim"
				claimErr := os.Mkdir(claimDir, 0o700)
				if os.IsExist(claimErr) {
					if cInfo, cStatErr := os.Lstat(claimDir); cStatErr == nil && cInfo.Mode()&os.ModeSymlink == 0 && cInfo.IsDir() && time.Since(cInfo.ModTime()) > 30*time.Second {
						_ = os.Remove(claimDir)
						claimErr = os.Mkdir(claimDir, 0o700)
					}
				}
				if claimErr == nil {
					defer func() { _ = os.Remove(claimDir) }()
					reInfo, reStatErr := os.Lstat(lockPath)
					if reStatErr == nil && reInfo.Mode().IsRegular() && time.Since(reInfo.ModTime()) > staleAfter {
						stalePath := lockPath + ".stale." + token
						if renameErr := os.Rename(lockPath, stalePath); renameErr == nil {
							slog.Warn("removing stale clone lock file",
								"project", projectID,
								"lock_path", lockPath,
								"age", time.Since(reInfo.ModTime()).Round(time.Second).String(),
								"max_bg_timeout", staleAfter.String(),
							)
							_ = os.Remove(stalePath)
							if retryErr := createLock(); retryErr == nil {
								return token, nil
							} else if !os.IsExist(retryErr) {
								return "", fmt.Errorf("acquire clone lock for %q: %w", projectID, retryErr)
							}
						}
					} else if os.IsNotExist(reStatErr) {
						if retryErr := createLock(); retryErr == nil {
							return token, nil
						} else if !os.IsExist(retryErr) {
							return "", fmt.Errorf("acquire clone lock for %q: %w", projectID, retryErr)
						}
					}
				}
			}
		}
	}
	return "", fmt.Errorf("a clone for %q is already in progress", projectID)
}

func releaseCloneLock(lockPath, token string) {
	if lockPath == "" || token == "" {
		return
	}
	cloneLockFileMu.Lock()
	defer cloneLockFileMu.Unlock()
	data, err := os.ReadFile(lockPath)
	if err != nil {
		return
	}
	if strings.TrimSpace(string(data)) == token {
		_ = os.Remove(lockPath)
	}
}

func (m *Manager) startCloneBG(projectID, alias, targetHost, targetDir, lockPath, lockToken string, args []string, timeout time.Duration) (*CloneRepoResult, error) {
	info, err := m.launchBGTask(bgLaunchSpec{
		IDPrefix:     "bg",
		Kind:         BGTaskKindClone,
		Project:      projectID,
		RepoRoot:     targetDir,
		WorkDir:      targetDir,
		CommandLabel: "git clone " + projectID,
		Timeout:      timeout,
		Prepare: func(taskCtx context.Context, _, _ string) (*bgPreparedCmd, error) {
			creds := m.controlCredentials()
			cmdEnv, finalArgs := creds.PrepareCommandForHost("git", targetHost, m.output.FilterEnv(os.Environ()), args)
			cmdEnv = security.SetEnvPairs(cmdEnv, [][2]string{
				{"GIT_TERMINAL_PROMPT", "0"},
				{"GIT_PAGER", "cat"},
				{"GIT_EDITOR", "false"},
			})
			cmd := exec.CommandContext(taskCtx, "git", finalArgs...)
			cmd.Dir = m.guard.Root()
			cmd.Env = cmdEnv

			redactMaxLen := creds.RedactMaxLen()
			redactFn := creds.RedactSecrets
			if m.output != nil {
				if outMax := m.output.MaxRedactValueLen(); outMax > redactMaxLen {
					redactMaxLen = outMax
				}
				redactFn = func(b []byte) []byte {
					return m.output.RedactSecrets(creds.RedactSecrets(b))
				}
			}
			return &bgPreparedCmd{
				Cmd:          cmd,
				RuntimeMode:  runtime.ModeDirect,
				Redact:       redactFn,
				RedactMaxLen: redactMaxLen,
				OnComplete: func(status BGStatus) {
					if status != BGStatusCompleted {
						_ = os.RemoveAll(targetDir)
					}
					releaseCloneLock(lockPath, lockToken)
				},
				OnStartError: func(_ *exec.Cmd, startErr error) error {
					if errors.Is(startErr, exec.ErrNotFound) {
						missing := missingToolName(startErr, "git")
						missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, startErr)
						m.NotifyMissingTool("clone_repo", projectID, missing, missingErr)
						return missingErr
					}
					return fmt.Errorf("start background git clone: %w", startErr)
				},
			}, nil
		},
	})
	if err != nil {
		return nil, err
	}

	return &CloneRepoResult{
		Project:     projectID,
		Alias:       alias,
		WorkDir:     targetDir,
		TaskID:      info.ID,
		Background:  true,
		Status:      string(BGStatusRunning),
		ExitCode:    -1,
		LogPath:     info.LogPath,
		RuntimeMode: runtime.ModeDirect,
	}, nil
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
