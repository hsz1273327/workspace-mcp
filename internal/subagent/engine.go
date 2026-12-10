package subagent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// RunMode distinguishes strict read-only code review from general write-capable task dispatch.
type RunMode string

const (
	// ModeReview enforces pi read-only built-in tools (--tools read,grep,find,ls) and --no-session.
	ModeReview RunMode = "review"
	// ModeDispatch runs general-purpose coding tasks with optional session persistence/resume.
	ModeDispatch RunMode = "dispatch"

	// ReadOnlyPiTools is the fixed read-only tool allowlist enforced for review_code and /v1/review.
	ReadOnlyPiTools = "read,grep,find,ls"

	maxCaptureBytes = 4 * 1024 * 1024 // 4 MiB
)

// RunRequest describes a single subagent execution request.
type RunRequest struct {
	Mode      RunMode
	WorkDir   string
	Prompt    string
	SessionID string
	Model     string
	Provider  string
	Timeout   time.Duration
}

// PreparedCommand bundles a ready-to-start *exec.Cmd with idempotent lifecycle hooks.
// Callers (such as Run or async dispatch_subagent) must invoke Release once execution completes,
// and may invoke Cancel on timeout/cancellation to terminate both the host process group and
// (in docker mode) the container-side pi process.
type PreparedCommand struct {
	Cmd     *exec.Cmd
	RunID   string
	Release func()
	Cancel  func()
}

// RunResult captures the structured outcome of a subagent execution.
type RunResult struct {
	ExitCode     int      `json:"exit_code"`
	FinalText    string   `json:"final_text"`
	SessionID    string   `json:"session_id,omitempty"`
	StopReason   string   `json:"stop_reason,omitempty"`
	ErrorMessage string   `json:"error_message,omitempty"`
	ToolCalls    []string `json:"tool_calls,omitempty"`
	RawOutput    string   `json:"raw_output,omitempty"`
	DurationMs   int64    `json:"duration_ms"`
	TimedOut     bool     `json:"timed_out"`
}

// Engine manages sideloaded `pi` subagent execution in either `docker` (DinD-managed container)
// or `direct` (local binary) mode with strict LLM API key isolation and output redaction.
type Engine struct {
	cfg           config.SubagentConfig
	runtime       string // "docker" or "direct"
	workspaceRoot string
	dockerBinary  string
	containerName string
	binary        string
	output        *security.OutputProcessor

	apiKeyNames []string          // sorted env var names
	apiKeyVals  map[string]string // resolved at startup; never exposed to run_bash/run_python/DevContainer
	secrets     []string          // sorted longest-first for redaction

	diffReviewPrompt string
	fullReviewPrompt string

	runSeq atomic.Uint64

	// Lock ordering: always acquire containerMu before mu if both are needed.
	containerMu      sync.Mutex
	mu               sync.Mutex
	containerRunning bool
	activeRuns       int
	lastUsed         time.Time
}

// NewEngine initializes the sideloaded subagent engine from config.
// Returns (nil, nil) when subagent.enabled is false.
func NewEngine(cfg config.SubagentConfig, workspaceRoot string, output *security.OutputProcessor) (*Engine, error) {
	if !cfg.Enabled {
		return nil, nil
	}

	rt := strings.ToLower(strings.TrimSpace(cfg.Runtime))
	if rt == "" {
		rt = "docker"
	}
	dockerBin := strings.TrimSpace(cfg.DockerBinary)
	if dockerBin == "" {
		dockerBin = "docker"
	}
	containerName := strings.TrimSpace(cfg.DockerContainer)
	if containerName == "" {
		containerName = "workspace-mcp-subagent-pi"
	}
	bin := strings.TrimSpace(cfg.Binary)
	if bin == "" {
		bin = "pi"
	}

	apiVals := make(map[string]string, len(cfg.APIKeyEnvs))
	secretSet := make(map[string]struct{}, len(cfg.APIKeyEnvs)*2)
	var apiNames []string
	seenNames := make(map[string]struct{}, len(cfg.APIKeyEnvs))
	for _, rawName := range cfg.APIKeyEnvs {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		if _, dup := seenNames[name]; dup {
			continue
		}
		seenNames[name] = struct{}{}
		val := strings.TrimSpace(os.Getenv(name))
		if val == "" {
			return nil, fmt.Errorf("subagent.api_key_envs entry %q is not set or empty", name)
		}
		apiNames = append(apiNames, name)
		apiVals[name] = val
		secretSet[val] = struct{}{}
		if esc := url.QueryEscape(val); esc != "" && esc != val {
			secretSet[esc] = struct{}{}
		}
	}
	sort.Strings(apiNames)

	secrets := make([]string, 0, len(secretSet))
	for s := range secretSet {
		secrets = append(secrets, s)
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})

	if output == nil {
		output = security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"})
	}

	diffPrompt, err := resolveReviewPromptTemplate(cfg.ReviewPrompt, cfg.ReviewPromptFile, DefaultDiffReviewPrompt, "subagent.review_prompt_file")
	if err != nil {
		return nil, err
	}
	fullPrompt, err := resolveReviewPromptTemplate(cfg.FullReviewPrompt, cfg.FullReviewPromptFile, DefaultFullReviewPrompt, "subagent.full_review_prompt_file")
	if err != nil {
		return nil, err
	}

	return &Engine{
		cfg:           cfg,
		runtime:       rt,
		workspaceRoot: strings.TrimSpace(workspaceRoot),
		dockerBinary:  dockerBin,
		containerName: containerName,
		binary:        bin,
		output:        output,
		apiKeyNames:   apiNames,
		apiKeyVals:       apiVals,
		secrets:          secrets,
		diffReviewPrompt: diffPrompt,
		fullReviewPrompt: fullPrompt,
	}, nil
}

// Config returns a copy of the engine's SubagentConfig.
func (e *Engine) Config() config.SubagentConfig {
	if e == nil {
		return config.SubagentConfig{}
	}
	return e.cfg
}

// Summary returns non-sensitive startup metadata for structured logging.
func (e *Engine) Summary() map[string]any {
	if e == nil {
		return map[string]any{"enabled": false}
	}
	return map[string]any{
		"enabled":             true,
		"provider":            e.cfg.Provider,
		"runtime":             e.runtime,
		"review_enabled":      e.cfg.ReviewEnabled,
		"dispatch_enabled":    e.cfg.DispatchEnabled,
		"review_http_enabled": e.cfg.ReviewHTTP.Enabled,
		"api_key_env_count":   len(e.apiKeyNames),
	}
}

// RedactSecrets scrubs all resolved LLM API keys from raw bytes before output or log persistence.
func (e *Engine) RedactSecrets(raw []byte) []byte {
	if e == nil || len(e.secrets) == 0 || len(raw) == 0 {
		return raw
	}
	out := raw
	placeholder := []byte("[REDACTED]")
	for _, secret := range e.secrets {
		needle := []byte(secret)
		if bytes.Contains(out, needle) {
			out = bytes.ReplaceAll(out, needle, placeholder)
		}
	}
	return out
}

// RedactString scrubs all resolved LLM API keys from s.
func (e *Engine) RedactString(s string) string {
	if e == nil || len(e.secrets) == 0 || s == "" {
		return s
	}
	return string(e.RedactSecrets([]byte(s)))
}

// ValidateSessionID ensures an optional session_id cannot inject CLI flags or path traversal.
func ValidateSessionID(sessionID string) error {
	trimmed := strings.TrimSpace(sessionID)
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, "/\\ \t\r\n\x00") || strings.Contains(trimmed, "..") {
		return fmt.Errorf("invalid session_id %q", sessionID)
	}
	return nil
}

// BuildPiArgs constructs the non-interactive `pi` flag list for req.
// Prompts are delivered over stdin (not argv) to avoid Linux MAX_ARG_STRLEN limits
// and prevent prompt text from appearing in process argument listings.
func (e *Engine) BuildPiArgs(req RunRequest) ([]string, error) {
	if strings.TrimSpace(req.Prompt) == "" {
		return nil, errors.New("subagent prompt cannot be empty")
	}
	if err := ValidateSessionID(req.SessionID); err != nil {
		return nil, err
	}

	args := []string{"--mode", "json"}

	var provider, model string
	switch req.Mode {
	case ModeReview:
		args = append(args, "--tools", ReadOnlyPiTools, "--no-session")
		provider = firstNonEmpty(req.Provider, e.cfg.ReviewProviderName, e.cfg.ProviderName)
		model = firstNonEmpty(req.Model, e.cfg.ReviewModel, e.cfg.Model)
	case ModeDispatch:
		provider = firstNonEmpty(req.Provider, e.cfg.ProviderName)
		model = firstNonEmpty(req.Model, e.cfg.Model)
		sessionDir := strings.TrimSpace(e.cfg.SessionDir)
		sessionID := strings.TrimSpace(req.SessionID)
		if sessionDir != "" {
			args = append(args, "--session-dir", sessionDir)
		}
		if sessionID != "" {
			args = append(args, "--session", sessionID)
		} else if sessionDir == "" {
			args = append(args, "--no-session")
		}
	default:
		return nil, fmt.Errorf("unsupported subagent run mode %q", req.Mode)
	}

	if provider != "" {
		if strings.HasPrefix(provider, "-") || strings.ContainsAny(provider, "\r\n\x00") {
			return nil, fmt.Errorf("invalid provider %q", provider)
		}
		args = append(args, "--provider", provider)
	}
	if model != "" {
		if strings.HasPrefix(model, "-") || strings.ContainsAny(model, "\r\n\x00") {
			return nil, fmt.Errorf("invalid model %q", model)
		}
		args = append(args, "--model", model)
	}

	return args, nil
}

// PrepareCommand builds a PreparedCommand for req, tracking activeRuns to protect the
// managed DinD container from idle reclamation during both sync Run() and async dispatch.
// The prompt is piped via Cmd.Stdin, and only filtered base env plus configured API keys
// are exposed (never control-plane git/gh/tea credentials).
func (e *Engine) PrepareCommand(ctx context.Context, req RunRequest) (*PreparedCommand, error) {
	if e == nil {
		return nil, errors.New("subagent engine is not enabled")
	}
	workDir := strings.TrimSpace(req.WorkDir)
	if workDir == "" {
		return nil, errors.New("subagent work_dir cannot be empty")
	}
	piArgs, err := e.BuildPiArgs(req)
	if err != nil {
		return nil, err
	}

	baseEnv := e.output.FilterEnv(os.Environ())
	runID := fmt.Sprintf("r%d-%d", e.runSeq.Add(1), time.Now().UnixNano())

	e.mu.Lock()
	e.activeRuns++
	e.lastUsed = time.Now()
	e.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			e.mu.Lock()
			if e.activeRuns > 0 {
				e.activeRuns--
			}
			e.lastUsed = time.Now()
			e.mu.Unlock()
		})
	}

	if e.runtime == "direct" {
		cmd := exec.CommandContext(ctx, e.binary, piArgs...)
		cmd.Dir = workDir
		cmd.Stdin = strings.NewReader(req.Prompt)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmdEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
		cmdEnv = append(cmdEnv, baseEnv...)
		for _, k := range e.apiKeyNames {
			cmdEnv = append(cmdEnv, k+"="+e.apiKeyVals[k])
		}
		cmd.Env = cmdEnv

		var cancelOnce sync.Once
		cancel := func() {
			cancelOnce.Do(func() {
				killCmdGroup(cmd)
			})
		}
		return &PreparedCommand{
			Cmd:     cmd,
			RunID:   runID,
			Release: release,
			Cancel:  cancel,
		}, nil
	}

	// docker mode (managed container inside existing DinD daemon)
	if err := e.ensureDockerContainer(ctx, baseEnv); err != nil {
		release()
		return nil, err
	}

	// Record the container-side PID via POSIX sh before `exec "$@"` replaces sh with pi
	// (preserving stdin, stdout, stderr, and exit code under the exact same PID).
	pidFile := "/tmp/ws-pi-" + runID + ".pid"
	execArgs := make([]string, 0, len(piArgs)+11)
	execArgs = append(execArgs,
		"exec", "-i", "-w", workDir, e.containerName,
		"sh", "-c", `printf '%s\n' "$$" > "$1"; shift; exec "$@"`, "_", pidFile, e.binary,
	)
	execArgs = append(execArgs, piArgs...)

	cmd := exec.CommandContext(ctx, e.dockerBinary, execArgs...)
	cmd.Stdin = strings.NewReader(req.Prompt)
	cmd.Env = baseEnv
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	var cancelOnce sync.Once
	cancel := func() {
		cancelOnce.Do(func() {
			killCmdGroup(cmd)
			e.killDockerRun(pidFile, baseEnv)
		})
	}

	return &PreparedCommand{
		Cmd:     cmd,
		RunID:   runID,
		Release: release,
		Cancel:  cancel,
	}, nil
}

// Run executes a subagent request synchronously (bounded by req.Timeout or configured timeouts),
// scrubs all resolved LLM API keys from captured output, and parses `pi --mode json` output.
func (e *Engine) Run(ctx context.Context, req RunRequest) (*RunResult, error) {
	if e == nil {
		return nil, errors.New("subagent engine is not enabled")
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = e.cfg.DefaultTimeout.Duration
	}
	if e.cfg.MaxTimeout.Duration > 0 && timeout > e.cfg.MaxTimeout.Duration {
		timeout = e.cfg.MaxTimeout.Duration
	}

	execCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	prep, err := e.PrepareCommand(execCtx, req)
	if err != nil {
		return nil, err
	}
	defer prep.Release()

	cmd := prep.Cmd

	var stdoutBuf, stderrBuf boundedBuffer
	stdoutBuf.limit = maxCaptureBytes
	stderrBuf.limit = maxCaptureBytes
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start subagent (%s): %w", e.runtime, err)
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
		prep.Cancel()
		waitErr = <-waitDone
	}
	if execCtx.Err() != nil {
		if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			timedOut = true
		}
		// Ensure idempotent host + container cleanup runs even if exec.CommandContext
		// terminated the local process before select picked <-execCtx.Done().
		prep.Cancel()
	}

	duration := time.Since(start)
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}

	cleanStdout := e.RedactSecrets(stdoutBuf.Bytes())
	cleanStderr := e.RedactSecrets(stderrBuf.Bytes())
	parsed := ParsePiJSONL(cleanStdout)

	errMsg := parsed.ErrorMessage
	if errMsg == "" && exitCode != 0 && len(cleanStderr) > 0 {
		errMsg = strings.TrimSpace(string(cleanStderr))
	}

	rawCombined := strings.TrimSpace(string(cleanStdout))
	if len(cleanStderr) > 0 {
		if rawCombined != "" {
			rawCombined += "\n"
		}
		rawCombined += strings.TrimSpace(string(cleanStderr))
	}

	return &RunResult{
		ExitCode:     exitCode,
		FinalText:    parsed.FinalText,
		SessionID:    parsed.SessionID,
		StopReason:   parsed.StopReason,
		ErrorMessage: errMsg,
		ToolCalls:    parsed.ToolCalls,
		RawOutput:    rawCombined,
		DurationMs:   duration.Milliseconds(),
		TimedOut:     timedOut,
	}, nil
}

func (e *Engine) killDockerRun(pidFile string, baseEnv []string) {
	if e == nil || e.runtime != "docker" || strings.TrimSpace(pidFile) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	killCmd := exec.CommandContext(ctx, e.dockerBinary,
		"exec", e.containerName,
		"sh", "-c",
		`pid=$(cat "$1" 2>/dev/null || true); rm -f "$1"; if [ -n "$pid" ]; then kill -TERM -- -"$pid" "$pid" 2>/dev/null || true; sleep 0.2; kill -KILL -- -"$pid" "$pid" 2>/dev/null || true; fi`,
		"_", pidFile,
	)
	killCmd.Env = baseEnv
	_ = killCmd.Run()
}

func (e *Engine) ensureDockerContainer(ctx context.Context, baseEnv []string) error {
	e.containerMu.Lock()
	defer e.containerMu.Unlock()

	inspectCmd := exec.CommandContext(ctx, e.dockerBinary, "inspect", "-f", "{{.State.Running}}", e.containerName)
	inspectCmd.Env = baseEnv
	if out, err := inspectCmd.Output(); err == nil && strings.TrimSpace(string(out)) == "true" {
		e.mu.Lock()
		e.containerRunning = true
		e.lastUsed = time.Now()
		e.mu.Unlock()
		return nil
	}

	// Remove any stopped/stale container with the same name before launching cleanly.
	rmCmd := exec.CommandContext(ctx, e.dockerBinary, "rm", "-f", e.containerName)
	rmCmd.Env = baseEnv
	_ = rmCmd.Run()

	runArgs := []string{
		"run", "-d",
		"--name", e.containerName,
		"--label", "workspace-mcp.managed=true",
		"--label", "workspace-mcp.role=subagent",
	}
	if e.workspaceRoot != "" {
		runArgs = append(runArgs, "-v", e.workspaceRoot+":"+e.workspaceRoot)
	}
	if sd := strings.TrimSpace(e.cfg.SessionDir); sd != "" {
		runArgs = append(runArgs, "-v", sd+":"+sd)
	}

	// Pass only env var names via `-e NAME` and supply values via cmd.Env so API keys
	// never appear in process arguments or `ps` output.
	runEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
	runEnv = append(runEnv, baseEnv...)
	for _, k := range e.apiKeyNames {
		runArgs = append(runArgs, "-e", k)
		runEnv = append(runEnv, k+"="+e.apiKeyVals[k])
	}

	runArgs = append(runArgs,
		"--entrypoint", "sh",
		strings.TrimSpace(e.cfg.DockerImage),
		"-c", "while true; do sleep 3600; done",
	)

	runCmd := exec.CommandContext(ctx, e.dockerBinary, runArgs...)
	runCmd.Env = runEnv
	if out, err := runCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("start subagent docker container %q: %w: %s", e.containerName, err, e.RedactString(strings.TrimSpace(string(out))))
	}

	e.mu.Lock()
	e.containerRunning = true
	e.lastUsed = time.Now()
	e.mu.Unlock()
	return nil
}

// ReclaimIdle stops and removes the managed DinD subagent container if it has been idle
// longer than subagent.idle_ttl and no subagent run is currently active.
func (e *Engine) ReclaimIdle(ctx context.Context, now time.Time) bool {
	if e == nil || e.runtime != "docker" || e.cfg.IdleTTL.Duration <= 0 {
		return false
	}
	// Fast path without blocking on containerMu when clearly not reclaimable.
	e.mu.Lock()
	if !e.containerRunning || e.activeRuns > 0 || e.lastUsed.IsZero() || now.Sub(e.lastUsed) < e.cfg.IdleTTL.Duration {
		e.mu.Unlock()
		return false
	}
	e.mu.Unlock()

	// Serialize against ensureDockerContainer so a new run cannot inspect & exec
	// against a container that is mid-removal.
	e.containerMu.Lock()
	defer e.containerMu.Unlock()

	e.mu.Lock()
	if !e.containerRunning || e.activeRuns > 0 || e.lastUsed.IsZero() || now.Sub(e.lastUsed) < e.cfg.IdleTTL.Duration {
		e.mu.Unlock()
		return false
	}
	e.containerRunning = false
	e.mu.Unlock()

	rmCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	rmCmd := exec.CommandContext(rmCtx, e.dockerBinary, "rm", "-f", e.containerName)
	rmCmd.Env = e.output.FilterEnv(os.Environ())
	_ = rmCmd.Run()
	return true
}

// Shutdown stops and removes the managed DinD subagent container (if any).
func (e *Engine) Shutdown() {
	if e == nil || e.runtime != "docker" {
		return
	}
	e.containerMu.Lock()
	defer e.containerMu.Unlock()

	e.mu.Lock()
	running := e.containerRunning
	e.containerRunning = false
	e.mu.Unlock()
	if !running {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rmCmd := exec.CommandContext(ctx, e.dockerBinary, "rm", "-f", e.containerName)
	rmCmd.Env = e.output.FilterEnv(os.Environ())
	_ = rmCmd.Run()
}

func killCmdGroup(cmd *exec.Cmd) {
	if cmd == nil || cmd.Process == nil {
		return
	}
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
		_ = cmd.Process.Kill()
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

type boundedBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	origLen := len(p)
	if b.limit <= 0 {
		_, _ = b.buf.Write(p)
		return origLen, nil
	}
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = b.buf.Write(p)
	}
	return origLen, nil
}

func (b *boundedBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]byte, b.buf.Len())
	copy(out, b.buf.Bytes())
	return out
}
