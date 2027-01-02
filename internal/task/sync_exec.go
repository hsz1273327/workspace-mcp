package task

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// waitForCommandContext waits for cmd.Wait() while honoring ctx cancellation without
// racing killProcessGroup(cmd) against a leader PID that cmd.Wait() has already reaped.
// Why: Callers configure cmd with ConfigureManagedProcessGroup (cmd.Cancel = nil)
// so procutil.WaitWithContext owns cancellation exclusively and tears down the full
// process group (-pid) under ReapGuard without racing os/exec's watchCtx goroutine.
func waitForCommandContext(ctx context.Context, cmd *exec.Cmd, onCancel func()) (error, bool) {
	return procutil.WaitWithContext(ctx, cmd, nil, onCancel)
}

// RunBash executes a shell script synchronously inside a <host>/<owner>/<repo> directory.
// Direct invocations of gh or tea are rejected so forge CLIs always run on the control plane
// via RunControlCLI.
func (m *Manager) RunBash(ctx context.Context, project, workDir, script string, timeout time.Duration) (*SyncResult, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errcode.New(errcode.InvalidParams, "script cannot be empty")
	}
	if forbidden, ok := detectForbiddenShellCLI(script); ok {
		return nil, formatForbiddenShellCLIError("run_bash", forbidden)
	}
	return m.runSyncWithOptions(ctx, project, workDir, "bash", []string{"-c", script}, timeout, false, false, false, "")
}

func (m *Manager) runBashFromBridge(ctx context.Context, project, workDir, script string, timeout time.Duration, exemptBGTaskID string) (*SyncResult, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errcode.New(errcode.InvalidParams, "script cannot be empty")
	}
	if forbidden, ok := detectForbiddenShellCLI(script); ok {
		return nil, formatForbiddenShellCLIError("run_bash", forbidden)
	}
	return m.runSyncWithOptions(ctx, project, workDir, "bash", []string{"-c", script}, timeout, false, true, true, exemptBGTaskID)
}

// RunPython executes a python3 script synchronously inside a <host>/<owner>/<repo> directory.
// It always executes directly on the control plane (outside DevContainer) so scripts work even
// when a project's DevContainer lacks python3 or fails to start.
func (m *Manager) RunPython(ctx context.Context, project, workDir, script string, timeout time.Duration) (*SyncResult, error) {
	if strings.TrimSpace(script) == "" {
		return nil, errcode.New(errcode.InvalidParams, "script cannot be empty")
	}
	return m.runSync(ctx, project, workDir, "python3", []string{"-c", script}, timeout, true)
}

// execControlCLI executes a control-plane CLI ("git", "gh", or "tea") directly outside
// DevContainer on behalf of the strongly-typed git_workflow and forge_workflow engines.
//
// Why: All user-facing invocations must arrive via typed workflow actions rather than
// free-form argument arrays, so this unexported executor enforces .git/config safety,
// remote ownership, host-scoped credentials, and non-interactive env uniformly.
func (m *Manager) execControlCLI(ctx context.Context, project, resolvedDir, cli string, args []string, timeout time.Duration, checkRemotes bool, runCommitPolicy bool) (*SyncResult, error) {
	trimmedCLI := strings.TrimSpace(cli)
	switch trimmedCLI {
	case "git", "gh", "tea":
	default:
		return nil, errcode.Newf(errcode.InvalidParams, "unsupported internal control-plane CLI %q", cli)
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))

	releaseSync, err := m.beginSyncActivity(repoRoot)
	if err != nil {
		return nil, err
	}
	defer releaseSync()

	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()
	unregisterCancel := m.registerSyncCancel(cancel)
	defer unregisterCancel()

	taskID := fmt.Sprintf("cli-%d", m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", taskID, time.Now().UnixNano())
	slog.Debug("executing control-plane CLI",
		"task_id", taskID,
		"project", project,
		"runtime_mode", runtime.ModeDirect,
		"repo_root", repoRoot,
		"work_dir", resolvedDir,
		"cli", trimmedCLI,
	)

	var (
		finalArgs []string
		cmdEnv    []string
		creds     *ControlCredentials
	)
	var policyWarnings []string
	if trimmedCLI == "git" {
		finalArgs, cmdEnv, creds, err = m.prepareControlGitExec(project, repoRoot, resolvedDir, args, checkRemotes)
		if err != nil {
			return nil, err
		}
		if runCommitPolicy {
			policyWarnings, err = m.evaluateGitCommitPolicy(execCtx, repoRoot, resolvedDir, project, args, cmdEnv)
			if err != nil {
				return nil, err
			}
		}
	} else {
		if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
			return nil, wrapErrCode(errcode.PolicyBlocked, "repository git config blocked by policy", err)
		}
		effectiveArgs := append([]string(nil), args...)
		creds = m.controlCredentials()
		cmdCreds := creds
		targetHost := extractHostFromProjectID(project)
		//Why: Validate configured .git/config remotes for all gh/tea calls so a tampered
		// origin URL can never redirect control-plane credentials to another repo.
		if err := validateRepoRemotesMatchProject(resolvedDir, project, creds); err != nil {
			return nil, err
		}
		if trimmedCLI == "gh" && cmdCreds != nil && cmdCreds.ghConfigured && targetHost != "" {
			expectedGHHost := strings.TrimSpace(cmdCreds.ghHost)
			if expectedGHHost == "" {
				expectedGHHost = "github.com"
			}
			if !forgeHostMatches(targetHost, expectedGHHost) {
				return nil, errcode.Newf(errcode.PolicyBlocked, "blocked gh operation for project %q: configured GitHub host is %q, not %q", project, expectedGHHost, targetHost)
			}
		}
		if trimmedCLI == "tea" && cmdCreds != nil && cmdCreds.teaConfigured && targetHost != "" {
			loginName, ok := cmdCreds.GiteaLoginNameForHost(targetHost)
			if !ok {
				return nil, errcode.Newf(errcode.PolicyBlocked, "blocked tea operation for project %q: no configured Gitea login matches host %q", project, targetHost)
			}
			//Why: Explicitly pin --login to the project host's matching Gitea login so tea never
			// falls back to an unrelated default login on another Gitea server. In tea v0.16.x,
			// --login is a subcommand flag (not a global option), so it must follow the subcommand.
			effectiveArgs = insertTeaLoginFlag(effectiveArgs, loginName)
		}
		cmdEnv, finalArgs = security.StripAmbientGitRepoEnv(m.output.FilterEnv(os.Environ())), effectiveArgs
		if cmdCreds != nil {
			cmdEnv, finalArgs = cmdCreds.PrepareCommandForHost(trimmedCLI, targetHost, cmdEnv, effectiveArgs)
		}
		//Why: Strip GH_REPO unconditionally (even when cmdCreds is nil) so ambient host env
		// cannot redirect gh commands away from the validated repository.
		cmdEnv = filterEnvKeys(cmdEnv, map[string]struct{}{"GH_REPO": {}}, "")
		ghEnv := append(security.SafeGitEnvPairs(),
			[2]string{"GH_PAGER", "cat"},
			[2]string{"GH_EDITOR", "false"},
			[2]string{"GH_BROWSER", "false"},
			[2]string{"BROWSER", "false"},
		)
		cmdEnv = security.SetEnvPairs(cmdEnv, ghEnv)
	}
	cmd := exec.Command(trimmedCLI, finalArgs...)
	cmd.Dir = resolvedDir
	cmd.Env = cmdEnv

	procutil.ConfigureManagedProcessGroup(cmd)
	attachDirectTaskRunTag(cmd, execID)
	buf := m.newSyncOutputBuffer(taskID, creds)
	cmd.Stdout = buf
	cmd.Stderr = buf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, trimmedCLI)
			missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, err)
			toolName := "forge_workflow"
			if trimmedCLI == "git" {
				toolName = "git_workflow"
			}
			m.NotifyMissingTool(toolName, resolvedDir, missing, missingErr)
			return nil, missingErr
		}
		return nil, wrapErrCode(errcode.ExecFailed, "start control-plane CLI failed", fmt.Errorf("start control-plane CLI %q: %w", trimmedCLI, err))
	}

	waitErr, timedOut := waitForCommandContext(execCtx, cmd, func() {
		procutil.KillTaggedProcesses(taskRunIDEnv, execID, syscall.SIGKILL)
	})
	procutil.KillTaggedProcesses(taskRunIDEnv, execID, syscall.SIGKILL)

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	inline, truncated, logPath, procErr := m.finalizeSyncOutputForProject(taskID, project, buf)
	if procErr != nil {
		return nil, procErr
	}

	if exitCode == 127 && !timedOut {
		now := time.Now()
		m.dispatchNotification(notify.TaskCompletionEvent{
			TaskID:     taskID,
			Project:    project,
			WorkDir:    resolvedDir,
			Command:    trimmedCLI,
			Status:     string(BGStatusFailed),
			ExitCode:   exitCode,
			StartedAt:  start,
			FinishedAt: now,
			LogPath:    logPath,
			OutputTail: inline,
		})
	}

	slog.Debug("control-plane CLI finished",
		"task_id", taskID,
		"project", project,
		"runtime_mode", runtime.ModeDirect,
		"cli", trimmedCLI,
		"exit_code", exitCode,
		"timed_out", timedOut,
		"duration_ms", duration.Milliseconds(),
	)

	var warnings []string
	//Why: Only surface non-blocking commit-policy warnings when the git command itself succeeded so failed commits stay noise-free.
	if exitCode == 0 && len(policyWarnings) > 0 {
		warnings = policyWarnings
	}
	return &SyncResult{
		ExitCode:    exitCode,
		Output:      inline,
		Truncated:   truncated,
		LogPath:     logPath,
		LogID:       spilledLogID(taskID, logPath),
		DurationMs:  duration.Milliseconds(),
		TimedOut:    timedOut,
		RuntimeMode: runtime.ModeDirect,
		Warnings:    warnings,
	}, nil
}

// resolveCanonicalProject derives the canonical <host>/<owner>/<repo> ID from resolvedDir,
// rejects non-repository directories, and ensures any explicit project argument matches it.
func (m *Manager) resolveCanonicalProject(project, workDir, resolvedDir string) (string, error) {
	derived := m.guard.ProjectID(resolvedDir)
	if derived == "" {
		return "", errcode.Newf(errcode.InvalidParams, "work_dir %q must be inside a <host>/<owner>/<repo> repository", workDir)
	}
	trimmed := strings.TrimSpace(project)
	if trimmed == "" {
		return derived, nil
	}
	normalized := strings.Trim(filepath.ToSlash(trimmed), "/")
	if normalized != derived {
		return "", errcode.Newf(errcode.InvalidParams, "project %q does not match canonical repository %q derived from work_dir %q", project, derived, workDir)
	}
	return derived, nil
}

func (m *Manager) cleanupDevContainerExec(repoRoot, execID string) {
	if m.cleanupExecHook != nil {
		m.cleanupExecHook(repoRoot, execID)
		return
	}
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.router.CleanupDevContainerExecution(cleanupCtx, repoRoot, execID); err != nil {
		slog.Debug("failed to clean up in-container processes",
			"repo_root", repoRoot,
			"exec_id", execID,
			"error", err,
		)
	}
}

func (m *Manager) runSync(ctx context.Context, project, workDir, command string, args []string, timeout time.Duration, forceDirect bool) (*SyncResult, error) {
	return m.runSyncWithOptions(ctx, project, workDir, command, args, timeout, forceDirect, false, false, "")
}

func (m *Manager) runSyncWithOptions(ctx context.Context, project, workDir, command string, args []string, timeout time.Duration, forceDirect, allowDuringScopedDispatch, requireDevContainer bool, exemptBGTaskID string) (*SyncResult, error) {
	resolvedDir, err := m.guard.ResolveDir(workDir)
	if err != nil {
		return nil, err
	}
	project, err = m.resolveCanonicalProject(project, workDir, resolvedDir)
	if err != nil {
		return nil, err
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))

	//Why: Check activeGitWrite and increment activeSync in the same m.mu critical section
	// so a background git fetch/pull cannot race between the check and registration, while
	// read-only git_workflow (execControlCLI -> beginSyncActivity) remains allowed.
	releaseSync, err := m.beginSyncActivityChecked(repoRoot, project, allowDuringScopedDispatch, true)
	if err != nil {
		return nil, err
	}
	defer releaseSync()

	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()
	unregisterCancel := m.registerSyncCancel(cancel)
	defer unregisterCancel()

	taskID := fmt.Sprintf("sync-%d", m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", taskID, time.Now().UnixNano())

	var executor runtime.Executor
	if forceDirect {
		executor = &runtime.DirectExecutor{}
	} else {
		executor, err = m.router.ResolveChecked(project, repoRoot)
		if err != nil {
			return nil, err
		}
		if requireDevContainer && executor.Mode() != runtime.ModeDevContainer {
			return nil, errcode.Newf(errcode.IsolationUnavailable, "devcontainer bridge fail-closed for %q: resolved executor mode is %s (expected devcontainer)", project, executor.Mode())
		}
	}
	slog.Debug("executing sync command",
		"task_id", taskID,
		"project", project,
		"runtime_mode", executor.Mode(),
		"repo_root", repoRoot,
		"work_dir", resolvedDir,
		"command", command,
	)

	filteredEnv := m.output.FilterEnv(os.Environ())
	var cmd *exec.Cmd
	if executor.Mode() == runtime.ModeDirect {
		tempDir, tmpErr := os.MkdirTemp("", "ws-direct-tmp-*")
		if tmpErr != nil {
			return nil, fmt.Errorf("create ephemeral sandbox temp dir: %w", tmpErr)
		}
		defer func() { _ = os.RemoveAll(tempDir) }()

		cmd, err = security.PrepareLandlockCommand(execCtx, security.LandlockCommandRequest{
			Config:   m.limits.Sandbox,
			RepoRoot: repoRoot,
			WorkDir:  resolvedDir,
			TempDir:  tempDir,
			Command:  command,
			Args:     args,
			Env:      filteredEnv,
		})
		if err != nil {
			err = wrapErrCode(errcode.IsolationUnavailable, "sandbox isolation unavailable", err)
		}
	} else {
		cmd, err = m.prepareDevContainerCommand(execCtx, executor, repoRoot, 1, 0, exemptBGTaskID, runtime.CommandSpec{
			ProjectName: project,
			RepoRoot:    repoRoot,
			WorkDir:     resolvedDir,
			ExecID:      execID,
			Command:     command,
			Args:        args,
			Env:         filteredEnv,
		})
	}
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			m.NotifyMissingTool("sync", resolvedDir, missingToolName(err, command), err)
		}
		return nil, err
	}

	//Why: Invoke the test hook before process-group, run-tag, and stdio setup so any
	// replacement *exec.Cmd flows through the exact same configuration path.
	if m.prepareSyncCmdHook != nil {
		cmd = m.prepareSyncCmdHook(cmd)
	}

	procutil.ConfigureManagedProcessGroup(cmd)
	if executor.Mode() == runtime.ModeDirect {
		attachDirectTaskRunTag(cmd, execID)
	}
	buf := m.newSyncOutputBuffer(taskID, nil)
	cmd.Stdout = buf
	cmd.Stderr = buf

	//Why: DevContainerExecutor.PrepareCommand returns a context-less exec.Command to avoid
	// watchCtx + WaitDelay bypass; fail closed before Start() if execCtx was already canceled.
	if err := execCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, wrapErrCode(errcode.ExecTimeout, "command timed out before start", err)
		}
		return nil, err
	}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, command)
			missingErr := fmt.Errorf("required tool %q not found in PATH; install it on the host or use the workspace-mcp Docker image: %w", missing, err)
			m.NotifyMissingTool("sync", resolvedDir, missing, missingErr)
			return nil, missingErr
		}
		return nil, wrapErrCode(errcode.ExecFailed, "start command failed", fmt.Errorf("start command: %w", err))
	}

	cleanedUp := false
	waitErr, timedOut := waitForCommandContext(execCtx, cmd, func() {
		if executor.Mode() == runtime.ModeDevContainer {
			m.cleanupDevContainerExec(repoRoot, execID)
			cleanedUp = true
		} else if executor.Mode() == runtime.ModeDirect {
			procutil.KillTaggedProcesses(taskRunIDEnv, execID, syscall.SIGKILL)
		}
	})
	// Always clean up tagged in-container processes on completion (including normal exit)
	// so detached background processes cannot survive past command return and bypass
	// post-run role write-policy enforcement.
	if !cleanedUp && executor.Mode() == runtime.ModeDevContainer {
		m.cleanupDevContainerExec(repoRoot, execID)
	} else if executor.Mode() == runtime.ModeDirect {
		//Why: Terminate any setsid/setpgid-detached descendants spawned by direct-mode
		// sync commands on cancel, timeout, or normal exit.
		procutil.KillTaggedProcesses(taskRunIDEnv, execID, syscall.SIGKILL)
	}

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	inline, truncated, logPath, procErr := m.finalizeSyncOutputForProject(taskID, project, buf)
	if procErr != nil {
		return nil, procErr
	}

	if exitCode == 127 && !timedOut {
		now := time.Now()
		m.dispatchNotification(notify.TaskCompletionEvent{
			TaskID:     taskID,
			Project:    project,
			WorkDir:    resolvedDir,
			Command:    command,
			Status:     string(BGStatusFailed),
			ExitCode:   exitCode,
			StartedAt:  start,
			FinishedAt: now,
			LogPath:    logPath,
			OutputTail: inline,
		})
	}

	slog.Debug("sync command finished",
		"task_id", taskID,
		"project", project,
		"runtime_mode", executor.Mode(),
		"exit_code", exitCode,
		"timed_out", timedOut,
		"duration_ms", duration.Milliseconds(),
	)

	return &SyncResult{
		ExitCode:    exitCode,
		Output:      inline,
		Truncated:   truncated,
		LogPath:     logPath,
		LogID:       spilledLogID(taskID, logPath),
		DurationMs:  duration.Milliseconds(),
		TimedOut:    timedOut,
		RuntimeMode: executor.Mode(),
	}, nil
}

// prepareDevContainerCommand runs executor.PrepareCommand and, whenever repoRoot does not
// already have a tracked running Dev Container, acquires an exclusive per-repo lifecycle
// guard across ValidateDevContainerConfig + implicit `devcontainer up` so concurrent direct
// commands (such as run_python) cannot mutate .devcontainer/devcontainer.json mid-validation.
func (m *Manager) prepareDevContainerCommand(
	ctx context.Context,
	executor runtime.Executor,
	repoRoot string,
	ownSyncCount int,
	ownPendingBGCount int,
	exemptBGTaskID string,
	spec runtime.CommandSpec,
) (*exec.Cmd, error) {
	if repoRoot != "" && !m.router.IsDevContainerTracked(repoRoot) {
		releaseLifecycle, err := m.acquireImplicitLifecycle(repoRoot, ownSyncCount, ownPendingBGCount, exemptBGTaskID)
		if err != nil {
			return nil, err
		}
		defer releaseLifecycle()
	}
	return executor.PrepareCommand(ctx, spec)
}

// isExecNotFound reports whether err wraps os/exec.ErrNotFound so non-subprocess
// helper files can preserve missing-CLI sentinels without importing os/exec.
func isExecNotFound(err error) bool {
	return errors.Is(err, exec.ErrNotFound)
}
