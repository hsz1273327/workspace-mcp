package runtime

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Mode identifies how commands are executed for a workspace.
type Mode string

const (
	ModeAuto         Mode = "auto"
	ModeDirect       Mode = "direct"
	ModeDevContainer Mode = "devcontainer"
)

// CommandSpec describes a command to prepare for execution.
type CommandSpec struct {
	ProjectName string
	WorkDir     string
	Command     string
	Args        []string
	Env         []string
}

// Executor prepares an exec.Cmd for a specific runtime backend.
type Executor interface {
	Mode() Mode
	PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error)
}

// DirectExecutor executes commands directly in the host environment.
type DirectExecutor struct{}

// Mode returns ModeDirect.
func (e *DirectExecutor) Mode() Mode {
	return ModeDirect
}

// PrepareCommand builds a direct host exec.Cmd.
func (e *DirectExecutor) PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error) {
	cmd := exec.CommandContext(ctx, spec.Command, spec.Args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	return cmd, nil
}

type stopContainerFunc func(ctx context.Context, workDir string) error

// DevContainerExecutor delegates command execution to the devcontainer CLI.
type DevContainerExecutor struct {
	cli      string
	mu       sync.Mutex
	lastUsed map[string]time.Time
	nowFn    func() time.Time
	stopFn   stopContainerFunc
}

// NewDevContainerExecutor creates a DevContainerExecutor using the given CLI binary name or path.
func NewDevContainerExecutor(cli string) *DevContainerExecutor {
	if strings.TrimSpace(cli) == "" {
		cli = "devcontainer"
	}
	return &DevContainerExecutor{
		cli:      cli,
		lastUsed: make(map[string]time.Time),
		nowFn:    time.Now,
		stopFn:   stopDevContainerByFolder,
	}
}

// Mode returns ModeDevContainer.
func (e *DevContainerExecutor) Mode() Mode {
	return ModeDevContainer
}

// EnsureUp starts or reuses the Dev Container for workDir on demand.
func (e *DevContainerExecutor) EnsureUp(ctx context.Context, workDir string) error {
	cmd := exec.CommandContext(ctx, e.cli, "up", "--workspace-folder", workDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("devcontainer up failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	e.Touch(workDir)
	return nil
}

// PrepareCommand wraps the requested command in `devcontainer exec --workspace-folder <dir> ...`.
func (e *DevContainerExecutor) PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error) {
	args := make([]string, 0, 4+len(spec.Args))
	args = append(args, "exec", "--workspace-folder", spec.WorkDir, spec.Command)
	args = append(args, spec.Args...)

	cmd := exec.CommandContext(ctx, e.cli, args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	e.Touch(spec.WorkDir)
	return cmd, nil
}

// Touch records the latest activity timestamp for workDir to support idle container tracking.
func (e *DevContainerExecutor) Touch(workDir string) {
	e.mu.Lock()
	e.lastUsed[workDir] = e.nowFn()
	e.mu.Unlock()
}

// LastUsed returns the most recent usage timestamp for workDir, if tracked.
func (e *DevContainerExecutor) LastUsed(workDir string) (time.Time, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t, ok := e.lastUsed[workDir]
	return t, ok
}

// ReclaimIdle stops tracked Dev Containers that have been idle longer than idleTTL
// and returns the workspace paths successfully reclaimed.
func (e *DevContainerExecutor) ReclaimIdle(ctx context.Context, idleTTL time.Duration) []string {
	if idleTTL <= 0 {
		return nil
	}
	now := e.nowFn()
	e.mu.Lock()
	var stale []string
	for dir, ts := range e.lastUsed {
		if now.Sub(ts) >= idleTTL {
			stale = append(stale, dir)
		}
	}
	e.mu.Unlock()

	var reclaimed []string
	for _, dir := range stale {
		e.mu.Lock()
		ts, ok := e.lastUsed[dir]
		stillStale := ok && e.nowFn().Sub(ts) >= idleTTL
		e.mu.Unlock()
		if !stillStale {
			continue
		}

		if err := e.stopFn(ctx, dir); err == nil {
			e.mu.Lock()
			evicted := false
			if curTS, exists := e.lastUsed[dir]; exists && curTS.Equal(ts) {
				delete(e.lastUsed, dir)
				evicted = true
			}
			e.mu.Unlock()
			if evicted {
				reclaimed = append(reclaimed, dir)
			}
		}
	}
	return reclaimed
}

func stopDevContainerByFolder(ctx context.Context, workDir string) error {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return err
	}
	listCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	filter := "label=devcontainer.local_folder=" + workDir
	psCmd := exec.CommandContext(listCtx, dockerPath, "ps", "-q", "--filter", filter)
	out, err := psCmd.Output()
	if err != nil {
		return err
	}
	ids := strings.Fields(string(out))
	if len(ids) == 0 {
		return nil
	}

	stopCtx, stopCancel := context.WithTimeout(ctx, 30*time.Second)
	defer stopCancel()
	args := append([]string{"stop"}, ids...)
	return exec.CommandContext(stopCtx, dockerPath, args...).Run()
}

// Router selects DirectExecutor or DevContainerExecutor based on configuration and project files.
type Router struct {
	defaultMode  Mode
	overrides    map[string]Mode
	direct       *DirectExecutor
	devContainer *DevContainerExecutor
}

// NewRouter creates a runtime Router.
func NewRouter(defaultMode Mode, overrides map[string]Mode, devContainerCLI string) *Router {
	if defaultMode == "" {
		defaultMode = ModeAuto
	}
	copied := make(map[string]Mode, len(overrides))
	for k, v := range overrides {
		copied[k] = v
	}
	return &Router{
		defaultMode:  defaultMode,
		overrides:    copied,
		direct:       &DirectExecutor{},
		devContainer: NewDevContainerExecutor(devContainerCLI),
	}
}

// Resolve selects the appropriate Executor for the given project and working directory.
func (r *Router) Resolve(projectName, workDir string) Executor {
	mode := r.defaultMode
	if projectName != "" {
		if ov, ok := r.overrides[projectName]; ok {
			mode = ov
		}
	}

	switch mode {
	case ModeDirect:
		return r.direct
	case ModeDevContainer:
		return r.devContainer
	default:
		if hasDevContainerConfig(workDir) {
			return r.devContainer
		}
		return r.direct
	}
}

// ReclaimIdleDevContainers triggers idle container reclamation on the underlying DevContainerExecutor.
func (r *Router) ReclaimIdleDevContainers(ctx context.Context, idleTTL time.Duration) []string {
	return r.devContainer.ReclaimIdle(ctx, idleTTL)
}

func hasDevContainerConfig(workDir string) bool {
	if workDir == "" {
		return false
	}
	info, err := os.Stat(filepath.Join(workDir, ".devcontainer", "devcontainer.json"))
	return err == nil && !info.IsDir()
}
