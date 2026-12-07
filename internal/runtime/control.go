package runtime

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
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
	folder := strings.TrimSpace(workspaceFolder)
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

// Rebuild recreates the Dev Container for workspaceFolder using
// `devcontainer up --remove-existing-container --workspace-folder <folder>`,
// serialized by the per-repository startup lock.
func (e *DevContainerExecutor) Rebuild(ctx context.Context, workspaceFolder string) error {
	folder := strings.TrimSpace(workspaceFolder)
	if folder == "" {
		return errors.New("workspace folder cannot be empty")
	}
	if !hasDevContainerConfig(folder) {
		return fmt.Errorf("repository %q has no .devcontainer/devcontainer.json", folder)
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
	if _, err := exec.LookPath(e.cli); err != nil {
		return fmt.Errorf("required tool %q not found in PATH; install @devcontainers/cli on the host or use the workspace-mcp Docker image: %w", e.cli, err)
	}
	cmd := exec.CommandContext(ctx, e.cli, "up", "--remove-existing-container", "--workspace-folder", workspaceFolder)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("devcontainer rebuild failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// Stop stops any running Dev Container for workspaceFolder and evicts it from idle tracking.
// It returns true if a running container was stopped, or false if none was running.
func (e *DevContainerExecutor) Stop(ctx context.Context, workspaceFolder string) (bool, error) {
	folder := strings.TrimSpace(workspaceFolder)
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
	e.mu.Lock()
	delete(e.lastUsed, workspaceFolder)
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

// RebuildDevContainer rebuilds the Dev Container for repoRoot.
func (r *Router) RebuildDevContainer(ctx context.Context, repoRoot string) error {
	return r.devContainer.Rebuild(ctx, repoRoot)
}

// StopDevContainer stops the Dev Container for repoRoot.
func (r *Router) StopDevContainer(ctx context.Context, repoRoot string) (bool, error) {
	return r.devContainer.Stop(ctx, repoRoot)
}
