package runtime

import (
	"context"
	"errors"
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

const (
	devContainerShellFallbackScript       = `if command -v bash >/dev/null 2>&1; then exec bash -c "$1"; else exec sh -c "$1"; fi`
	devContainerSubdirShellFallbackScript = `cd -- "$1" && if command -v bash >/dev/null 2>&1; then exec bash -c "$2"; else exec sh -c "$2"; fi`
	devContainerSubdirExecScript          = `cd -- "$1" && shift && exec "$@"`
)

// CommandSpec describes a command to prepare for execution.
type CommandSpec struct {
	ProjectName string
	RepoRoot    string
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

type isRunningFunc func(ctx context.Context, workspaceFolder string) (bool, error)
type upContainerFunc func(ctx context.Context, workspaceFolder string) error
type stopContainerFunc func(ctx context.Context, workDir string) error

// DevContainerExecutor delegates command execution to the devcontainer CLI.
type DevContainerExecutor struct {
	cli         string
	mu          sync.Mutex
	lastUsed    map[string]time.Time
	wsLocks     map[string]*sync.Mutex
	nowFn       func() time.Time
	isRunningFn isRunningFunc
	upFn        upContainerFunc
	stopFn      stopContainerFunc
}

// NewDevContainerExecutor creates a DevContainerExecutor using the given CLI binary name or path.
func NewDevContainerExecutor(cli string) *DevContainerExecutor {
	if strings.TrimSpace(cli) == "" {
		cli = "devcontainer"
	}
	e := &DevContainerExecutor{
		cli:         cli,
		lastUsed:    make(map[string]time.Time),
		wsLocks:     make(map[string]*sync.Mutex),
		nowFn:       time.Now,
		isRunningFn: isDevContainerRunning,
		stopFn:      stopDevContainerByFolder,
	}
	e.upFn = e.runDevContainerUp
	return e
}

// Mode returns ModeDevContainer.
func (e *DevContainerExecutor) Mode() Mode {
	return ModeDevContainer
}

func (e *DevContainerExecutor) workspaceLock(folder string) *sync.Mutex {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.wsLocks == nil {
		e.wsLocks = make(map[string]*sync.Mutex)
	}
	lk, ok := e.wsLocks[folder]
	if !ok {
		lk = &sync.Mutex{}
		e.wsLocks[folder] = lk
	}
	return lk
}

func (e *DevContainerExecutor) runDevContainerUp(ctx context.Context, workspaceFolder string) error {
	cmd := exec.CommandContext(ctx, e.cli, "up", "--workspace-folder", workspaceFolder)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("devcontainer up failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// EnsureUp starts or reuses the Dev Container for workspaceFolder on demand.
// Concurrent calls for the same workspaceFolder are serialized to avoid duplicate startups.
func (e *DevContainerExecutor) EnsureUp(ctx context.Context, workspaceFolder string) error {
	folder := strings.TrimSpace(workspaceFolder)
	if folder == "" {
		return errors.New("workspace folder cannot be empty")
	}

	lk := e.workspaceLock(folder)
	lk.Lock()
	defer lk.Unlock()

	if e.isRunningFn != nil {
		if running, err := e.isRunningFn(ctx, folder); err == nil && running {
			e.Touch(folder)
			return nil
		}
	}

	if err := e.upFn(ctx, folder); err != nil {
		return err
	}
	e.Touch(folder)
	return nil
}

// PrepareCommand ensures the Dev Container is running on demand and wraps the requested
// command in `devcontainer exec --workspace-folder <repoRoot> ...`, with POSIX sh fallback
// when a minimal container image does not ship bash.
func (e *DevContainerExecutor) PrepareCommand(ctx context.Context, spec CommandSpec) (*exec.Cmd, error) {
	folder := strings.TrimSpace(spec.RepoRoot)
	if folder == "" {
		folder = spec.WorkDir
	}
	if err := e.EnsureUp(ctx, folder); err != nil {
		return nil, err
	}

	relSubDir := computeRelativeSubdir(folder, spec.WorkDir)
	args := buildDevContainerExecArgs(folder, relSubDir, spec.Command, spec.Args)

	cmd := exec.CommandContext(ctx, e.cli, args...)
	cmd.Dir = spec.WorkDir
	if len(spec.Env) > 0 {
		cmd.Env = spec.Env
	}
	e.Touch(folder)
	return cmd, nil
}

func computeRelativeSubdir(repoRoot, workDir string) string {
	if workDir == "" || repoRoot == "" || workDir == repoRoot {
		return ""
	}
	rel, err := filepath.Rel(repoRoot, workDir)
	if err != nil || rel == "." || rel == "" || strings.HasPrefix(rel, "..") {
		return ""
	}
	return filepath.ToSlash(rel)
}

func buildDevContainerExecArgs(workspaceFolder, relSubDir, command string, args []string) []string {
	prefix := []string{"exec", "--workspace-folder", workspaceFolder}

	// For shell commands ("bash -c <script>"), probe for bash inside the container and
	// transparently fall back to POSIX sh so minimal images (e.g. Alpine) still work.
	if command == "bash" && len(args) == 2 && args[0] == "-c" {
		if relSubDir != "" {
			return append(prefix, "sh", "-c", devContainerSubdirShellFallbackScript, "_", relSubDir, args[1])
		}
		return append(prefix, "sh", "-c", devContainerShellFallbackScript, "_", args[1])
	}

	if relSubDir != "" {
		out := make([]string, 0, len(prefix)+6+len(args))
		out = append(out, prefix...)
		out = append(out, "sh", "-c", devContainerSubdirExecScript, "_", relSubDir, command)
		out = append(out, args...)
		return out
	}

	out := make([]string, 0, len(prefix)+1+len(args))
	out = append(out, prefix...)
	out = append(out, command)
	out = append(out, args...)
	return out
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

func isDevContainerRunning(ctx context.Context, workspaceFolder string) (bool, error) {
	dockerPath, err := exec.LookPath("docker")
	if err != nil {
		return false, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	filter := "label=devcontainer.local_folder=" + workspaceFolder
	psCmd := exec.CommandContext(checkCtx, dockerPath, "ps", "-q", "--filter", filter, "--filter", "status=running")
	out, err := psCmd.Output()
	if err != nil {
		return false, err
	}
	return len(strings.Fields(string(out))) > 0, nil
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
