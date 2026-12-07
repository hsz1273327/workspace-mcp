package task

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

// CloneRepoResult captures the outcome of a controlled control-plane git clone operation.
type CloneRepoResult struct {
	Project     string       `json:"project"`
	WorkDir     string       `json:"work_dir"`
	ExitCode    int          `json:"exit_code"`
	Output      string       `json:"output"`
	Truncated   bool         `json:"truncated"`
	LogPath     string       `json:"log_path,omitempty"`
	DurationMs  int64        `json:"duration_ms"`
	TimedOut    bool         `json:"timed_out"`
	RuntimeMode runtime.Mode `json:"runtime_mode"`
}

// CloneRepo clones a remote Git repository into <workspace.root>/<host>/<owner>/<repo>
// on the control plane (always outside DevContainer) without shell interpretation.
func (m *Manager) CloneRepo(ctx context.Context, rawURL, branch string, depth int, timeout time.Duration) (*CloneRepoResult, error) {
	trimmedURL := strings.TrimSpace(rawURL)
	_, _, _, projectID, err := parseCanonicalCloneURL(trimmedURL)
	if err != nil {
		return nil, err
	}

	if !m.guard.IsProjectAllowed(projectID) {
		return nil, fmt.Errorf("project %q is not in allowed_projects", projectID)
	}

	trimmedBranch := strings.TrimSpace(branch)
	if trimmedBranch != "" {
		if strings.HasPrefix(trimmedBranch, "-") || hasASCIIControl(trimmedBranch) || strings.ContainsAny(trimmedBranch, " \t") {
			return nil, fmt.Errorf("invalid branch name %q", branch)
		}
	}
	if depth < 0 {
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
	lockPath := targetDir + ".clone.lock"
	lockFile, lockErr := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if lockErr != nil {
		if os.IsExist(lockErr) {
			return nil, fmt.Errorf("a clone for %q is already in progress", projectID)
		}
		return nil, fmt.Errorf("acquire clone lock for %q: %w", projectID, lockErr)
	}
	_ = lockFile.Close()
	defer func() { _ = os.Remove(lockPath) }()

	if _, statErr := os.Stat(targetDir); statErr == nil {
		return nil, fmt.Errorf("target repository %q already exists", projectID)
	} else if !os.IsNotExist(statErr) {
		return nil, fmt.Errorf("check target repository %q: %w", projectID, statErr)
	}

	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()

	args := []string{"clone"}
	if trimmedBranch != "" {
		args = append(args, "--branch", trimmedBranch)
	}
	if depth > 0 {
		args = append(args, "--depth", strconv.Itoa(depth))
	}
	args = append(args, "--", trimmedURL, targetDir)

	taskID := fmt.Sprintf("clone-%d", m.seq.Add(1))
	slog.Debug("cloning repository on control plane",
		"task_id", taskID,
		"project", projectID,
		"target_dir", targetDir,
		"branch", trimmedBranch,
		"depth", depth,
	)

	cmd := exec.CommandContext(execCtx, "git", args...)
	cmd.Dir = m.guard.Root()
	cmd.Env = m.output.FilterEnv(os.Environ())

	configureProcessGroup(cmd)
	buf := newLockedBuffer(maxSyncMemoryBytes, nil)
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

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		timedOut = errors.Is(execCtx.Err(), context.DeadlineExceeded)
		killProcessGroup(cmd)
		waitErr = <-waitDone
	}
	if !timedOut && errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		timedOut = true
	}

	duration := time.Since(start)
	exitCode := extractExitCode(waitErr)
	inline, truncated, logPath, procErr := m.output.Process(taskID, buf.Bytes())
	if procErr != nil {
		return nil, procErr
	}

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

	return &CloneRepoResult{
		Project:     projectID,
		WorkDir:     targetDir,
		ExitCode:    exitCode,
		Output:      inline,
		Truncated:   truncated,
		LogPath:     logPath,
		DurationMs:  duration.Milliseconds(),
		TimedOut:    timedOut,
		RuntimeMode: runtime.ModeDirect,
	}, nil
}

// parseCanonicalCloneURL validates rawURL (supporting https://, http://, ssh://, and SCP-style
// user@host:owner/repo.git) and extracts the canonical <host>/<owner>/<repo> segments.
func parseCanonicalCloneURL(rawURL string) (host, owner, repo, projectID string, err error) {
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
	if strings.Contains(trimmed, "://") {
		u, parseErr := url.Parse(trimmed)
		if parseErr != nil {
			return "", "", "", "", fmt.Errorf("invalid repository url: %w", parseErr)
		}
		scheme := strings.ToLower(u.Scheme)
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
		host = strings.TrimSpace(u.Hostname())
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
		host = strings.TrimSpace(hostSpec[atIdx+1:])
		pathPart = trimmed[colonIdx+1:]
	}

	if host == "" || host == "." || host == ".." || strings.HasPrefix(host, "-") || hasASCIIControl(host) || strings.ContainsAny(host, "/\\") {
		return "", "", "", "", fmt.Errorf("invalid repository host %q", host)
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

func isValidRepoSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	if hasASCIIControl(seg) {
		return false
	}
	return !strings.ContainsAny(seg, "/\\ \t")
}

func hasASCIIControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
