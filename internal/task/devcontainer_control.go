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
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

// DevContainerControlOptions configures a devcontainer_control operation.
type DevContainerControlOptions struct {
	Project    string
	WorkDir    string
	Action     string
	Background bool
	Timeout    time.Duration
}

// DevContainerControlResult summarizes the outcome of a devcontainer_control call.
type DevContainerControlResult struct {
	Project        string       `json:"project"`
	RepoRoot       string       `json:"repo_root"`
	Action         string       `json:"action"`
	HasConfig      bool         `json:"has_config"`
	ConfiguredMode runtime.Mode `json:"configured_mode"`
	Running        bool         `json:"running"`
	Started        bool         `json:"started,omitempty"`
	Stopped        bool         `json:"stopped,omitempty"`
	Rebuilt        bool         `json:"rebuilt,omitempty"`
	Tracked        bool         `json:"tracked"`
	LastUsedAt     *time.Time   `json:"last_used_at,omitempty"`
	TaskID         string       `json:"task_id,omitempty"`
	Background     bool         `json:"background,omitempty"`
	Status         string       `json:"status,omitempty"`
	LogPath        string       `json:"log_path,omitempty"`
}

// ControlDevContainer inspects, starts, rebuilds, or stops the Dev Container associated with workDir.
// Starting, rebuilding, or stopping is rejected while synchronous or background tasks are active on that repo.
func (m *Manager) ControlDevContainer(ctx context.Context, project, workDir, action string, timeout time.Duration) (*DevContainerControlResult, error) {
	return m.ControlDevContainerWithOptions(ctx, DevContainerControlOptions{
		Project: project,
		WorkDir: workDir,
		Action:  action,
		Timeout: timeout,
	})
}

// ControlDevContainerWithOptions inspects, starts, rebuilds, or stops the Dev Container associated with workDir,
// supporting background execution for long-running up and rebuild operations.
func (m *Manager) ControlDevContainerWithOptions(ctx context.Context, opts DevContainerControlOptions) (*DevContainerControlResult, error) {
	act := strings.ToLower(strings.TrimSpace(opts.Action))
	switch act {
	case "status", "up", "rebuild", "stop":
	default:
		return nil, fmt.Errorf("invalid devcontainer_control action %q (must be status, up, rebuild, or stop)", opts.Action)
	}
	if opts.Background && act != "up" && act != "rebuild" {
		return nil, fmt.Errorf("background=true is only supported for action \"up\" or \"rebuild\" (got %q)", act)
	}

	resolvedDir, err := m.guard.ResolveDir(opts.WorkDir)
	if err != nil {
		return nil, err
	}
	project, err := m.resolveCanonicalProject(opts.Project, opts.WorkDir, resolvedDir)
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

	// Protect active synchronous or background tasks from having their Dev Container disrupted
	// or concurrently started/rebuilt.
	activeRoots := m.ActiveRepoRoots()
	if _, active := activeRoots[repoRoot]; active {
		return nil, fmt.Errorf("cannot %s devcontainer for %q while synchronous or background tasks are running", act, project)
	}

	// For synchronous lifecycle actions, atomically reserve an in-flight sync slot under
	// m.mu so concurrent run_bash/start_bg/devcontainer_control calls cannot race between
	// the conflict check above and the actual execution below.
	if !opts.Background {
		releaseSync, busy, reserveErr := m.reserveSyncSlot(repoRoot)
		if reserveErr != nil {
			return nil, reserveErr
		}
		if busy {
			return nil, fmt.Errorf("cannot %s devcontainer for %q while synchronous or background tasks are running", act, project)
		}
		defer releaseSync()
	}

	if act == "up" {
		if opts.Background {
			st, stErr := m.router.DevContainerStatus(ctx, project, repoRoot)
			if stErr == nil {
				if !st.HasConfig {
					return nil, fmt.Errorf("repository %q has no .devcontainer/devcontainer.json", repoRoot)
				}
				if st.Running {
					m.router.MarkDevContainerTracked(repoRoot)
					refreshed, _ := m.router.DevContainerStatus(ctx, project, repoRoot)
					if refreshed != nil {
						st = refreshed
					}
					return &DevContainerControlResult{
						Project:        project,
						RepoRoot:       st.RepoRoot,
						Action:         act,
						HasConfig:      st.HasConfig,
						ConfiguredMode: st.ConfiguredMode,
						Running:        true,
						Started:        false,
						Tracked:        true,
						LastUsedAt:     st.LastUsedAt,
					}, nil
				}
			}
			return m.startDevContainerLifecycleBG(project, repoRoot, act, opts.Timeout)
		}

		effTimeout := clampTimeout(opts.Timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
		execCtx, cancel := context.WithTimeout(ctx, effTimeout)
		defer cancel()

		started, err := m.router.UpDevContainer(execCtx, repoRoot)
		if err != nil {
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
				Started:        started,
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
			Started:        started,
			Tracked:        st.Tracked,
			LastUsedAt:     st.LastUsedAt,
		}, nil
	}

	if act == "rebuild" {
		if opts.Background {
			return m.startDevContainerLifecycleBG(project, repoRoot, act, opts.Timeout)
		}

		// Synchronous rebuild is bounded by MaxSyncTimeout (not MaxBGTimeout) so it cannot
		// block past HTTP write_timeout or hold an activeSync slot for hours; long rebuilds
		// must use background=true.
		effTimeout := clampTimeout(opts.Timeout, m.limits.MaxSyncTimeout, m.limits.MaxSyncTimeout)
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
	effTimeout := clampTimeout(opts.Timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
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

func (m *Manager) startDevContainerLifecycleBG(project, repoRoot, act string, timeout time.Duration) (*DevContainerControlResult, error) {
	rebuild := act == "rebuild"

	commitBG, releaseBG, err := m.reserveBGSlot(repoRoot, func() error {
		if m.activeSync[repoRoot] > 0 || m.pendingBGRoots[repoRoot] > 0 {
			return fmt.Errorf("cannot %s devcontainer for %q while synchronous or background tasks are running", act, project)
		}
		for _, t := range m.tasks {
			t.mu.Lock()
			busy := t.info.Status == BGStatusRunning && t.repoRoot == repoRoot
			t.mu.Unlock()
			if busy {
				return fmt.Errorf("cannot %s devcontainer for %q while synchronous or background tasks are running", act, project)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	effTimeout := clampTimeout(timeout, m.limits.DefaultBGTimeout, m.limits.MaxBGTimeout)
	taskCtx, cancel := context.WithTimeout(context.Background(), effTimeout)

	cmd, err := m.router.PrepareDevContainerLifecycleCommand(taskCtx, repoRoot, rebuild)
	if err != nil {
		cancel()
		if errors.Is(err, exec.ErrNotFound) {
			m.NotifyMissingTool("devcontainer_control", repoRoot, missingToolName(err, m.router.DevContainerCLI()), err)
		}
		return nil, err
	}
	cmd.Env = runtime.SanitizeDevContainerEnv(m.output.FilterEnv(os.Environ()))

	id := fmt.Sprintf("bg-%d", m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", id, time.Now().UnixNano())

	var logFile *os.File
	var logPath string
	if logDir := m.output.LogDir(); logDir != "" {
		if mkErr := os.MkdirAll(logDir, 0o700); mkErr != nil {
			cancel()
			return nil, fmt.Errorf("create task log dir: %w", mkErr)
		}
		logPath = filepath.Join(logDir, id+".log")
		f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if openErr != nil {
			cancel()
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
	}

	configureProcessGroup(cmd)
	buf := newLockedBuffer(maxBGMemoryBytes, logFile)
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		cancel()
		if logFile != nil {
			_ = logFile.Close()
		}
		if errors.Is(err, exec.ErrNotFound) {
			missing := missingToolName(err, m.router.DevContainerCLI())
			missingErr := fmt.Errorf("required tool %q not found in PATH; install @devcontainers/cli on the host or use the workspace-mcp Docker image: %w", missing, err)
			m.NotifyMissingTool("devcontainer_control", repoRoot, missing, missingErr)
			return nil, missingErr
		}
		return nil, fmt.Errorf("start background devcontainer %s: %w", act, err)
	}

	cmdDesc := "devcontainer up " + project
	if rebuild {
		cmdDesc = "devcontainer up --remove-existing-container " + project
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:          id,
			Project:     project,
			WorkDir:     repoRoot,
			Command:     cmdDesc,
			Status:      BGStatusRunning,
			StartedAt:   time.Now(),
			LogPath:     logPath,
			RuntimeMode: runtime.ModeDirect,
		},
		repoRoot: repoRoot,
		execID:   execID,
		cmd:      cmd,
		cancel:   cancel,
		buf:      buf,
		logFile:  logFile,
		doneCh:   make(chan struct{}),
		onComplete: func(status BGStatus) {
			if status == BGStatusCompleted {
				m.router.MarkDevContainerTracked(repoRoot)
			}
		},
	}

	if err := commitBG(id, bt); err != nil {
		return nil, err
	}

	slog.Debug("started background devcontainer lifecycle task",
		"task_id", id,
		"project", project,
		"action", act,
		"repo_root", repoRoot,
	)

	go m.watchBGTask(taskCtx, bt)

	return &DevContainerControlResult{
		Project:        project,
		RepoRoot:       repoRoot,
		Action:         act,
		HasConfig:      true,
		ConfiguredMode: m.router.EffectiveMode(project),
		Running:        false,
		Tracked:        false,
		TaskID:         id,
		Background:     true,
		Status:         string(BGStatusRunning),
		LogPath:        logPath,
	}, nil
}
