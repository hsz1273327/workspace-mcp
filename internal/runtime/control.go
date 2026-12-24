package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// DevContainerStatus reports the configuration, running state, and idle tracking metadata
// for a repository's Dev Container.
type DevContainerStatus struct {
	RepoRoot       string     `json:"repo_root"`
	HasConfig      bool       `json:"has_config"`
	ConfiguredMode Mode       `json:"configured_mode"`
	Running        bool       `json:"running"`
	Tracked        bool       `json:"tracked"`
	LastUsedAt     *time.Time `json:"last_used_at,omitempty"`
}

// Status inspects the Dev Container configuration and running state for workspaceFolder.
func (e *DevContainerExecutor) Status(ctx context.Context, workspaceFolder string, configuredMode Mode) (*DevContainerStatus, error) {
	//Why: Normalize once at entry so locks, tracking, docker label queries, and CLI args agree.
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return nil, errors.New("workspace folder cannot be empty")
	}

	hasConfig := hasDevContainerConfig(folder)
	running := false
	if hasConfig && e.isRunningFn != nil {
		isRunning, err := e.isRunningFn(ctx, folder)
		if err != nil {
			return nil, fmt.Errorf("check devcontainer status: %w", err)
		}
		running = isRunning
	}

	status := &DevContainerStatus{
		RepoRoot:       folder,
		HasConfig:      hasConfig,
		ConfiguredMode: configuredMode,
		Running:        running,
	}
	if ts, ok := e.LastUsed(folder); ok {
		t := ts
		status.Tracked = true
		status.LastUsedAt = &t
	}
	return status, nil
}

// Up ensures the Dev Container for workspaceFolder is running, starting it if needed.
// It returns started=true when a new container startup was performed, or started=false
// when the container was already running (idempotent).
func (e *DevContainerExecutor) Up(ctx context.Context, workspaceFolder string) (bool, error) {
	//Why: Normalize once at entry so locks, tracking, docker label queries, and CLI args agree.
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return false, errors.New("workspace folder cannot be empty")
	}
	if !hasDevContainerConfig(folder) {
		return false, fmt.Errorf("repository %q has no .devcontainer/devcontainer.json", folder)
	}
	if err := e.validateConfig(folder); err != nil {
		return false, err
	}

	lk := e.workspaceLock(folder)
	lk.Lock()
	defer lk.Unlock()

	if e.isRunningFn != nil {
		if running, err := e.isRunningFn(ctx, folder); err == nil && running {
			e.Touch(folder)
			return false, nil
		}
	}

	if err := e.upFn(ctx, folder); err != nil {
		return false, err
	}
	e.Touch(folder)
	return true, nil
}

// PrepareLifecycleCommandWithCleanup constructs an exec.Cmd for `devcontainer up` (or rebuild)
// and returns a cleanup callback to remove any temporary `--override-config` file once the
// command completes or fails to start.
func (e *DevContainerExecutor) PrepareLifecycleCommandWithCleanup(ctx context.Context, workspaceFolder string, rebuild bool) (*exec.Cmd, func(), error) {
	noop := func() {}
	//Why: Normalize once at entry so locks, tracking, docker label queries, and CLI args agree.
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return nil, noop, errors.New("workspace folder cannot be empty")
	}
	if !hasDevContainerConfig(folder) {
		return nil, noop, fmt.Errorf("repository %q has no .devcontainer/devcontainer.json", folder)
	}
	args, cleanup, err := e.buildDevContainerUpArgs(folder, rebuild)
	if err != nil {
		return nil, noop, err
	}
	if _, err := exec.LookPath(e.cli); err != nil {
		cleanup()
		return nil, noop, fmt.Errorf("required tool %q not found in PATH; install @devcontainers/cli on the host or use the workspace-mcp Docker image: %w", e.cli, err)
	}

	//Why: Keep cmd.ctx nil so the BG supervisor owns cancellation and teardown without Go's watchCtx + WaitDelay bypass.
	cmd := exec.Command(e.cli, args...)
	cmd.Dir = folder
	cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	return cmd, cleanup, nil
}

// Rebuild recreates the Dev Container for workspaceFolder using
// `devcontainer up --remove-existing-container --workspace-folder <folder>`,
// serialized by the per-repository startup lock.
func (e *DevContainerExecutor) Rebuild(ctx context.Context, workspaceFolder string) error {
	//Why: Normalize once at entry so locks, tracking, docker label queries, and CLI args agree.
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return errors.New("workspace folder cannot be empty")
	}
	if !hasDevContainerConfig(folder) {
		return fmt.Errorf("repository %q has no .devcontainer/devcontainer.json", folder)
	}
	if err := e.validateConfig(folder); err != nil {
		return err
	}

	lk := e.workspaceLock(folder)
	lk.Lock()
	defer lk.Unlock()

	if err := e.runDevContainerRebuild(ctx, folder); err != nil {
		return err
	}
	e.Touch(folder)
	return nil
}

func (e *DevContainerExecutor) runDevContainerRebuild(ctx context.Context, workspaceFolder string) error {
	args, cleanup, err := e.buildDevContainerUpArgs(workspaceFolder, true)
	if err != nil {
		return err
	}
	defer cleanup()
	if _, err := exec.LookPath(e.cli); err != nil {
		return fmt.Errorf("required tool %q not found in PATH; install @devcontainers/cli on the host or use the workspace-mcp Docker image: %w", e.cli, err)
	}
	//Why: Keep cmd.ctx nil so procutil.RunWithContext owns cancellation without Go's watchCtx + WaitDelay bypass.
	cmd := exec.Command(e.cli, args...)
	cmd.Dir = workspaceFolder
	cmd.Env = sanitizeDevContainerExecEnv(e.sanitizeEnv(os.Environ()))
	out, err := runBoundedCombinedOutput(ctx, cmd, maxDevContainerLifecycleOutputBytes)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("devcontainer rebuild timed out (image pull or container build may still be needed); call devcontainer_control with action=\"rebuild\" and background=true, then wait with wait_bg/poll_bg before running commands: %w (%s)", ctx.Err(), out)
		}
		return fmt.Errorf("devcontainer rebuild failed: %w (%s)", err, out)
	}
	return nil
}

// Stop stops any running Dev Container for workspaceFolder and evicts it from idle tracking.
// It returns true if a running container was stopped, or false if none was running.
func (e *DevContainerExecutor) Stop(ctx context.Context, workspaceFolder string) (bool, error) {
	//Why: Normalize once at entry so locks, tracking, docker label queries, and CLI args agree.
	folder := normalizeRepoKey(workspaceFolder)
	if folder == "" {
		return false, errors.New("workspace folder cannot be empty")
	}

	lk := e.workspaceLock(folder)
	lk.Lock()
	defer lk.Unlock()

	if e.isRunningFn != nil {
		running, err := e.isRunningFn(ctx, folder)
		if err != nil {
			return false, fmt.Errorf("check devcontainer status: %w", err)
		}
		if !running {
			e.evictTracked(folder)
			return false, nil
		}
	}

	if err := e.stopFn(ctx, folder); err != nil {
		return false, fmt.Errorf("stop devcontainer: %w", err)
	}
	e.evictTracked(folder)
	return true, nil
}

func (e *DevContainerExecutor) evictTracked(workspaceFolder string) {
	key := normalizeRepoKey(workspaceFolder)
	if key == "" {
		return
	}
	e.mu.Lock()
	delete(e.lastUsed, key)
	e.mu.Unlock()
}

// EffectiveMode returns the configured runtime mode for projectName (override or default).
func (r *Router) EffectiveMode(projectName string) Mode {
	if projectName != "" {
		if ov, ok := r.overrides[projectName]; ok {
			return ov
		}
	}
	return r.defaultMode
}

// DevContainerCLI returns the configured devcontainer CLI binary name or path.
func (r *Router) DevContainerCLI() string {
	return r.devContainer.cli
}

// DevContainerStatus inspects the Dev Container status for projectName at repoRoot.
func (r *Router) DevContainerStatus(ctx context.Context, projectName, repoRoot string) (*DevContainerStatus, error) {
	return r.devContainer.Status(ctx, repoRoot, r.EffectiveMode(projectName))
}

// ValidateDevContainerConfig validates repoRoot's Dev Container configuration using
// the router's DevContainerExecutor sanitized + envFiltered lookup environment.
func (r *Router) ValidateDevContainerConfig(repoRoot string) error {
	return r.devContainer.ValidateConfig(repoRoot)
}

// UpDevContainer ensures the Dev Container for repoRoot is running.
func (r *Router) UpDevContainer(ctx context.Context, repoRoot string) (bool, error) {
	return r.devContainer.Up(ctx, repoRoot)
}

// PrepareDevContainerLifecycleCommandWithCleanup prepares a `devcontainer up` (or rebuild) command
// for asynchronous background execution and returns a cleanup callback for temporary override configs.
func (r *Router) PrepareDevContainerLifecycleCommandWithCleanup(ctx context.Context, repoRoot string, rebuild bool) (*exec.Cmd, func(), error) {
	return r.devContainer.PrepareLifecycleCommandWithCleanup(ctx, repoRoot, rebuild)
}

// RebuildDevContainer rebuilds the Dev Container for repoRoot.
func (r *Router) RebuildDevContainer(ctx context.Context, repoRoot string) error {
	return r.devContainer.Rebuild(ctx, repoRoot)
}

// StopDevContainer stops the Dev Container for repoRoot.
func (r *Router) StopDevContainer(ctx context.Context, repoRoot string) (bool, error) {
	return r.devContainer.Stop(ctx, repoRoot)
}
