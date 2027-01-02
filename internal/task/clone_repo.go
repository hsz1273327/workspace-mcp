package task

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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
	LogID       string       `json:"log_id,omitempty"`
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
		return nil, errcode.Newf(errcode.PolicyBlocked, "project %q is not in allowed_projects", projectID)
	}

	trimmedBranch := strings.TrimSpace(opts.Branch)
	if trimmedBranch != "" {
		if strings.HasPrefix(trimmedBranch, "-") || hasASCIIControl(trimmedBranch) || strings.ContainsAny(trimmedBranch, " \t") {
			return nil, errcode.Newf(errcode.InvalidParams, "invalid branch name %q", opts.Branch)
		}
	}
	if opts.Depth < 0 {
		return nil, errcode.New(errcode.InvalidParams, "depth cannot be negative")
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
		return nil, errcode.Newf(errcode.RepoBusy, "target repository %q already exists", projectID)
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

	return m.runCloneSync(ctx, projectID, alias, cloneURL, targetDir, trimmedBranch, opts.Depth, args, opts.Timeout)
}

func (m *Manager) runCloneSync(ctx context.Context, projectID, alias, cloneURL, targetDir, trimmedBranch string, depth int, args []string, timeout time.Duration) (*CloneRepoResult, error) {
	releaseSync, syncErr := m.beginSyncActivity(targetDir)
	if syncErr != nil {
		return nil, syncErr
	}
	defer releaseSync()

	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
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
		"depth", depth,
	)

	creds := m.controlCredentials()
	cmdEnv, finalArgs := creds.PrepareCommandForHost("git", extractGitHost(cloneURL, projectID), security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())), args)
	cmdEnv = security.SetEnvPairs(cmdEnv, [][2]string{
		{"GIT_TERMINAL_PROMPT", "0"},
		{"GIT_PAGER", "cat"},
		{"GIT_EDITOR", "false"},
	})
	//Why: Construct with exec.Command so os/exec watchCtx does not bypass ReapGuard; waitForCommandContext handles execCtx cancellation.
	cmd := exec.Command("git", finalArgs...)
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
		return nil, wrapErrCode(errcode.ExecFailed, "start git clone failed", fmt.Errorf("start git clone: %w", err))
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

	inline, truncated, logPath, procErr := m.finalizeSyncOutputForProject(taskID, projectID, buf)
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
		LogID:       spilledLogID(taskID, logPath),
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
			return "", errcode.Newf(errcode.RepoBusy, "a clone for %q is already in progress", projectID)
		}
		if statErr == nil && !info.Mode().IsRegular() {
			return "", errcode.Newf(errcode.PolicyBlocked, "clone lock path %q is not a regular file", lockPath)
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
	return "", errcode.Newf(errcode.RepoBusy, "a clone for %q is already in progress", projectID)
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
			cmdEnv, finalArgs := creds.PrepareCommandForHost("git", targetHost, security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())), args)
			cmdEnv = security.SetEnvPairs(cmdEnv, [][2]string{
				{"GIT_TERMINAL_PROMPT", "0"},
				{"GIT_PAGER", "cat"},
				{"GIT_EDITOR", "false"},
			})
			//Why: Keep cmd.ctx nil so configureBGCommandIO/watchBGTask owns cancellation without Go's watchCtx + WaitDelay bypass.
			cmd := exec.Command("git", finalArgs...)
			cmd.Dir = m.guard.Root()
			cmd.Env = cmdEnv

			var redactMaxLen int
			var redactFn func([]byte) []byte
			if creds != nil {
				redactMaxLen = creds.RedactMaxLen()
				redactFn = creds.RedactSecrets
			}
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
					return wrapErrCode(errcode.ExecFailed, "start background git clone failed", fmt.Errorf("start background git clone: %w", startErr))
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
