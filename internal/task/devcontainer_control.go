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

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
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
			return m.startDevContainerLifecycleBG(ctx, project, repoRoot, act, opts.Timeout)
		}

		effTimeout := clampTimeout(opts.Timeout, m.limits.DefaultSyncTimeout, m.limits.MaxSyncTimeout)
		execCtx, cancel := context.WithTimeout(ctx, effTimeout)
		defer cancel()
		unregCancel := m.registerSyncCancel(cancel)
		defer unregCancel()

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
			return m.startDevContainerLifecycleBG(ctx, project, repoRoot, act, opts.Timeout)
		}

		// Synchronous rebuild is bounded by MaxSyncTimeout (not MaxBGTimeout) so it cannot
		// block past HTTP write_timeout or hold an activeSync slot for hours; long rebuilds
		// must use background=true.
		effTimeout := clampTimeout(opts.Timeout, m.limits.MaxSyncTimeout, m.limits.MaxSyncTimeout)
		execCtx, cancel := context.WithTimeout(ctx, effTimeout)
		defer cancel()
		unregCancel := m.registerSyncCancel(cancel)
		defer unregCancel()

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
	unregCancel := m.registerSyncCancel(cancel)
	defer unregCancel()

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

func (m *Manager) startDevContainerLifecycleBG(ctx context.Context, project, repoRoot, act string, timeout time.Duration) (*DevContainerControlResult, error) {
	rebuild := act == "rebuild"

	commitBG, releaseBG, releaseLifecycle, err := m.reserveDevContainerLifecycleBGSlot(repoRoot, project, act)
	if err != nil {
		return nil, err
	}
	defer releaseBG()

	if act == "up" {
		st, stErr := m.router.DevContainerStatus(ctx, project, repoRoot)
		if stErr == nil {
			if !st.HasConfig {
				return nil, fmt.Errorf("repository %q has no .devcontainer/devcontainer.json", repoRoot)
			}
			if err := m.router.ValidateDevContainerConfig(repoRoot); err != nil {
				return nil, err
			}
			if st.Running {
				m.router.MarkDevContainerTracked(repoRoot)
				refreshed, refreshErr := m.router.DevContainerStatus(ctx, project, repoRoot)
				if refreshErr == nil && refreshed != nil {
					st = refreshed
				}
				if st.Running {
					return &DevContainerControlResult{
						Project:        project,
						RepoRoot:       st.RepoRoot,
						Action:         act,
						HasConfig:      st.HasConfig,
						ConfiguredMode: st.ConfiguredMode,
						Running:        st.Running,
						Started:        false,
						Tracked:        st.Tracked,
						LastUsedAt:     st.LastUsedAt,
					}, nil
				}
			}
		}
	}

	effTimeout := clampTimeout(timeout, m.limits.DefaultBGTimeout, m.limits.MaxBGTimeout)
	taskCtx, cancel := context.WithTimeout(m.baseContext(), effTimeout)

	cmd, cleanupOverride, err := m.router.PrepareDevContainerLifecycleCommandWithCleanup(taskCtx, repoRoot, rebuild)
	if err != nil {
		cancel()
		if errors.Is(err, exec.ErrNotFound) {
			m.NotifyMissingTool("devcontainer_control", repoRoot, missingToolName(err, m.router.DevContainerCLI()), err)
		}
		return nil, err
	}

	id := fmt.Sprintf("bg-%d", m.seq.Add(1))
	execID := fmt.Sprintf("%s-%d", id, time.Now().UnixNano())

	var logFile *os.File
	var logPath string
	if logDir := m.output.LogDir(); logDir != "" {
		if mkErr := os.MkdirAll(logDir, 0o700); mkErr != nil {
			cleanupOverride()
			cancel()
			return nil, fmt.Errorf("create task log dir: %w", mkErr)
		}
		logPath = filepath.Join(logDir, id+".log")
		f, openErr := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if openErr != nil {
			cleanupOverride()
			cancel()
			return nil, fmt.Errorf("create background log file: %w", openErr)
		}
		logFile = f
	}

	procutil.ConfigureManagedProcessGroup(cmd)
	var redactFn func([]byte) []byte
	redactMaxLen := 0
	if m.output != nil {
		if redactMaxLen = m.output.MaxRedactValueLen(); redactMaxLen > 0 {
			redactFn = m.output.RedactSecrets
		}
	}
	buf := newLockedBufferWithRedactor(maxBGMemoryBytes, logFile, redactFn, redactMaxLen)
	cmd.Stdout = buf
	cmd.Stderr = buf

	//Why: Re-check shuttingDown immediately before cmd.Start() so shutdown races do not
	// launch new background devcontainer lifecycle processes once Shutdown has started.
	if m.isShuttingDown() {
		cleanupOverride()
		cancel()
		if logFile != nil {
			_ = logFile.Close()
		}
		if logPath != "" {
			_ = os.Remove(logPath)
		}
		return nil, errors.New("task manager is shutting down")
	}

	if err := cmd.Start(); err != nil {
		cleanupOverride()
		cancel()
		if logFile != nil {
			_ = logFile.Close()
		}
		if logPath != "" {
			_ = os.Remove(logPath)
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
			Kind:        BGTaskKindDevContainer,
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
			defer cleanupOverride()
			defer releaseLifecycle()
			if status == BGStatusCompleted {
				m.router.MarkDevContainerTracked(repoRoot)
			}
		},
	}

	if err := commitBG(id, bt); err != nil {
		cleanupOverride()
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
