package task

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

// DevContainerControlResult summarizes the outcome of a devcontainer_control call.
type DevContainerControlResult struct {
	Project        string       `json:"project"`
	RepoRoot       string       `json:"repo_root"`
	Action         string       `json:"action"`
	HasConfig      bool         `json:"has_config"`
	ConfiguredMode runtime.Mode `json:"configured_mode"`
	Running        bool         `json:"running"`
	Stopped        bool         `json:"stopped,omitempty"`
	Rebuilt        bool         `json:"rebuilt,omitempty"`
	Tracked        bool         `json:"tracked"`
	LastUsedAt     *time.Time   `json:"last_used_at,omitempty"`
}

// ControlDevContainer inspects, rebuilds, or stops the Dev Container associated with workDir.
// Rebuilding or stopping is rejected while synchronous or background tasks are active on that repo.
func (m *Manager) ControlDevContainer(ctx context.Context, project, workDir, action string, timeout time.Duration) (*DevContainerControlResult, error) {
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "status", "rebuild", "stop":
	default:
		return nil, fmt.Errorf("invalid devcontainer_control action %q (must be status, rebuild, or stop)", action)
	}

	resolvedDir, err := m.guard.ResolveDir(workDir)
	if err != nil {
		return nil, err
	}
	project, err = m.resolveCanonicalProject(project, workDir, resolvedDir)
	if err != nil {
		return nil, err
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))

	if act == "status" {
		st, err := m.router.DevContainerStatus(ctx, project, repoRoot)
		if err != nil {
			return nil, err
		}
		return &DevContainerControlResult{
			Project:        project,
			RepoRoot:       st.RepoRoot,
			Action:         act,
			HasConfig:      st.HasConfig,
			ConfiguredMode: st.ConfiguredMode,
			Running:        st.Running,
			Tracked:        st.Tracked,
			LastUsedAt:     st.LastUsedAt,
		}, nil
	}

	// Protect active synchronous or background tasks from having their Dev Container disrupted.
	activeRoots := m.ActiveRepoRoots()
	if _, active := activeRoots[repoRoot]; active {
		return nil, fmt.Errorf("cannot %s devcontainer for %q while synchronous or background tasks are running", act, project)
	}

	if act == "rebuild" {
		effTimeout := clampTimeout(timeout, m.limits.MaxSyncTimeout, m.limits.MaxBGTimeout)
		execCtx, cancel := context.WithTimeout(ctx, effTimeout)
		defer cancel()

		if err := m.router.RebuildDevContainer(execCtx, repoRoot); err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				m.NotifyMissingTool("devcontainer_control", repoRoot, missingToolName(err, m.router.DevContainerCLI()), err)
			}
			return nil, err
		}

		st, err := m.router.DevContainerStatus(ctx, project, repoRoot)
		if err != nil {
			return &DevContainerControlResult{
				Project:        project,
				RepoRoot:       repoRoot,
				Action:         act,
				HasConfig:      true,
				ConfiguredMode: m.router.EffectiveMode(project),
				Running:        true,
				Rebuilt:        true,
				Tracked:        true,
			}, nil
		}
		return &DevContainerControlResult{
			Project:        project,
			RepoRoot:       st.RepoRoot,
			Action:         act,
			HasConfig:      st.HasConfig,
			ConfiguredMode: st.ConfiguredMode,
			Running:        st.Running,
			Rebuilt:        true,
			Tracked:        st.Tracked,
			LastUsedAt:     st.LastUsedAt,
		}, nil
	}

	// act == "stop"
	effTimeout := clampTimeout(timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
	execCtx, cancel := context.WithTimeout(ctx, effTimeout)
	defer cancel()

	stopped, err := m.router.StopDevContainer(execCtx, repoRoot)
	if err != nil {
		return nil, err
	}

	st, err := m.router.DevContainerStatus(ctx, project, repoRoot)
	if err != nil {
		return &DevContainerControlResult{
			Project:        project,
			RepoRoot:       repoRoot,
			Action:         act,
			ConfiguredMode: m.router.EffectiveMode(project),
			Running:        false,
			Stopped:        stopped,
			Tracked:        false,
		}, nil
	}
	return &DevContainerControlResult{
		Project:        project,
		RepoRoot:       st.RepoRoot,
		Action:         act,
		HasConfig:      st.HasConfig,
		ConfiguredMode: st.ConfiguredMode,
		Running:        st.Running,
		Stopped:        stopped,
		Tracked:        st.Tracked,
		LastUsedAt:     st.LastUsedAt,
	}, nil
}
