package subagent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// RunMode distinguishes strict read-only code review from general write-capable task dispatch.
type RunMode string

const (
	// ModeReview enforces pi read-only built-in tools (--tools read,grep,find,ls), --no-session,
	// and (in docker mode) an ephemeral --read-only container mounting ONLY the target repo as :ro.
	ModeReview RunMode = "review"
	// ModeDispatch runs general-purpose coding tasks with optional session persistence/resume
	// and (in docker mode) a per-repo hardened container mounting ONLY the target repo as :rw.
	ModeDispatch RunMode = "dispatch"

	// ReadOnlyPiTools is the fixed read-only tool allowlist enforced for review_code and /v1/review.
	ReadOnlyPiTools = "read,grep,find,ls"

	maxCaptureBytes = 4 * 1024 * 1024 // 4 MiB
	subagentRunIDEnv = "WORKSPACE_MCP_SUBAGENT_RUN_ID"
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
	// ExtraEnv holds optional non-secret control-plane bridge env vars (only forwarded in ModeDispatch).
	ExtraEnv []string
	// ExtraArgs holds optional role-configured CLI arguments (only forwarded in ModeDispatch).
	ExtraArgs []string
	// WritablePaths holds role-effective relative path globs for Landlock direct-mode write confinement.
	WritablePaths []string
	// DeniedPaths holds role-effective denied relative path globs for Landlock/Docker confinement.
	DeniedPaths []string
	// EnforceScope forces Landlock confinement in local mode even when WritablePaths is empty (read-only role).
	EnforceScope bool
	// ExtraRWPaths holds additional trusted host directories (e.g. per-run 0700 DevContainer bridge socket dir)
	// allowed inside Landlock when EnforceScope is active.
	ExtraRWPaths []string
	// ExtraROExecPaths holds additional trusted read-only executable files/directories
	// (e.g. the dc-exec DevContainer bridge helper) allowed inside Landlock when EnforceScope is active.
	ExtraROExecPaths []string
}

// PreparedCommand bundles a ready-to-start *exec.Cmd with idempotent lifecycle hooks.
// Callers (such as Run or async dispatch_subagent) must invoke Release once execution completes,
// and may invoke Cancel on timeout/cancellation to terminate both the host process group and
// (in docker mode) the container-side pi process or ephemeral review container.
type PreparedCommand struct {
	Cmd     *exec.Cmd
	RunID   string
	Release func()
	Cancel  func()
	reaped  *procutil.ReapGuard
}

// MarkReaped records that Cmd.Wait() has returned and the host leader PID has been reaped,
// preventing subsequent Cancel() calls from signaling a potentially recycled PID/PGID while
// still allowing idempotent container-side cleanup to run.
func (p *PreparedCommand) MarkReaped() {
	if p != nil {
		p.reaped.MarkReaped()
	}
}

// PinProcessGroup pins the started leader PID via pidfd (when supported) inside
// the underlying ReapGuard so Cancel() can safely tear down same-PGID descendants
// even after the leader exits or during WaitDelay until ClosePin() runs.
func (p *PreparedCommand) PinProcessGroup() bool {
	if p == nil || p.reaped == nil {
		return false
	}
	return p.reaped.Pin(p.Cmd)
}

// ClosePin releases any active pidfd pin held by this PreparedCommand's ReapGuard.
func (p *PreparedCommand) ClosePin() {
	if p == nil || p.reaped == nil {
		return
	}
	p.reaped.ClosePin()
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

type managedContainer struct {
	name       string
	repoRoot   string
	running    bool
	activeRuns int
	lastUsed   time.Time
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
	containerMu sync.Mutex
	mu          sync.Mutex
	containers  map[string]*managedContainer

	activeMu      sync.Mutex
	activeSeq     uint64
	activeCancels map[uint64]context.CancelFunc
	activeWG      sync.WaitGroup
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
	containerName := strings.TrimSpace(cfg.Container.NamePrefix)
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
		cfg:              cfg,
		runtime:          rt,
		workspaceRoot:    strings.TrimSpace(workspaceRoot),
		dockerBinary:     dockerBin,
		containerName:    containerName,
		binary:           bin,
		output:           output,
		apiKeyNames:      apiNames,
		apiKeyVals:       apiVals,
		secrets:          secrets,
		diffReviewPrompt: diffPrompt,
		fullReviewPrompt: fullPrompt,
		containers:       make(map[string]*managedContainer),
		activeCancels:    make(map[uint64]context.CancelFunc),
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
		"backend":             e.cfg.Backend,
		"runtime":             e.runtime,
		"review_enabled":      e.cfg.ReviewEnabled,
		"dispatch_enabled":    e.cfg.DispatchEnabled,
		"review_http_enabled": e.cfg.ReviewHTTP.Enabled,
		"api_key_env_count":   len(e.apiKeyNames),
	}
}

// RedactMaxLen returns the byte length of the longest resolved LLM API key secret
// (or 0 when no secrets are configured), used by streaming log redactors to size
// their cross-chunk overlap buffer.
func (e *Engine) RedactMaxLen() int {
	if e == nil || len(e.secrets) == 0 {
		return 0
	}
	return len(e.secrets[0])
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
		provider = firstNonEmpty(req.Provider, e.cfg.ReviewLLMProvider, e.cfg.LLMProvider)
		model = firstNonEmpty(req.Model, e.cfg.ReviewModel, e.cfg.Model)
	case ModeDispatch:
		provider = firstNonEmpty(req.Provider, e.cfg.LLMProvider)
		model = firstNonEmpty(req.Model, e.cfg.Model)
		sessionDir := e.dispatchSessionDir(req.WorkDir)
		sessionID := strings.TrimSpace(req.SessionID)
		if sessionDir != "" {
			args = append(args, "--session-dir", sessionDir)
		}
		if sessionID != "" {
			if sessionDir == "" {
				return nil, errors.New("session_id requires subagent.session_dir to be configured")
			}
			args = append(args, "--session", sessionID)
		} else if sessionDir == "" {
			args = append(args, "--no-session")
		}
		if len(req.ExtraArgs) > 0 {
			args = append(args, req.ExtraArgs...)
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

// dockerSecurityArgs builds the mandatory capability-drop, no-new-privileges,
// and resource limit flags applied to every managed subagent Docker container.
func (e *Engine) dockerSecurityArgs() []string {
	args := []string{
		"--cap-drop=ALL",
		"--security-opt=no-new-privileges:true",
	}
	if e.cfg.Container.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.Itoa(e.cfg.Container.PidsLimit))
	}
	if mem := strings.TrimSpace(e.cfg.Container.Memory); mem != "" {
		args = append(args, "--memory", mem)
	}
	if cpus := strings.TrimSpace(e.cfg.Container.CPUs); cpus != "" {
		args = append(args, "--cpus", cpus)
	}
	return args
}

// repoRootForWorkDir extracts the canonical single-repository root (<workspaceRoot>/<host>/<owner>/<repo>)
// for workDir so subagent containers mount ONLY the target repository and never sibling repositories.
func repoRootForWorkDir(workspaceRoot, workDir string) string {
	cleanWork := filepath.Clean(strings.TrimSpace(workDir))
	cleanWS := filepath.Clean(strings.TrimSpace(workspaceRoot))
	if cleanWS == "" || cleanWS == "." {
		return cleanWork
	}
	rel, err := filepath.Rel(cleanWS, cleanWork)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return cleanWork
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	if len(parts) >= 2 && parts[0] == ReviewWorktreeDirName {
		return filepath.Join(cleanWS, parts[0], parts[1])
	}
	if len(parts) >= 3 {
		return filepath.Join(cleanWS, parts[0], parts[1], parts[2])
	}
	return cleanWork
}

func (e *Engine) dispatchSessionDir(workDir string) string {
	sd := strings.TrimSpace(e.cfg.SessionDir)
	if sd == "" {
		return ""
	}
	wd := strings.TrimSpace(workDir)
	if wd == "" {
		return sd
	}
	repoRoot := repoRootForWorkDir(e.workspaceRoot, wd)
	return filepath.Join(sd, shortRepoHash(repoRoot))
}

func shortRepoHash(repoRoot string) string {
	sum := sha256.Sum256([]byte(filepath.Clean(repoRoot)))
	return hex.EncodeToString(sum[:4])
}

// PrepareCommand builds a PreparedCommand for req, enforcing strict read-only single-repo
// ephemeral containers for ModeReview and per-repo hardened containers for ModeDispatch.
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

	if e.runtime == "direct" {
		cmdEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames)+1)
		cmdEnv = append(cmdEnv, baseEnv...)
		for _, k := range e.apiKeyNames {
			cmdEnv = security.MergeEnvPairs(cmdEnv, []string{k + "=" + e.apiKeyVals[k]})
		}

		var releaseFn func()
		//Why: Tag direct-runtime subagent process trees with the unique runID so
		// post-reap cleanup can still terminate setsid()-detached descendants on Linux.
		cmdEnv = security.MergeEnvPairs(cmdEnv, []string{subagentRunIDEnv + "=" + runID})
		var cmd *exec.Cmd
		if req.Mode == ModeReview {
			// Confine direct-runtime review subagents to read-only access on workDir
			// plus an ephemeral temp directory via Linux Landlock so prompt injection
			// cannot read sibling repositories or host secret files.
			reviewTmpDir, mkErr := os.MkdirTemp("", "workspace-mcp-review-tmp-*")
			if mkErr != nil {
				return nil, fmt.Errorf("create direct review temp dir: %w", mkErr)
			}
			releaseFn = func() { _ = os.RemoveAll(reviewTmpDir) }
			cmdEnv = security.MergeEnvPairs(cmdEnv, []string{"HOME=" + reviewTmpDir})
			var extraRO []string
			if nodePath, lookErr := exec.LookPath("node"); lookErr == nil && nodePath != "" {
				extraRO = append(extraRO, nodePath)
			}
			var prepErr error
			cmd, prepErr = security.PrepareLandlockCommand(ctx, security.LandlockCommandRequest{
				Config: security.SandboxConfig{
					Mode:         security.SandboxLandlock,
					ExtraROPaths: extraRO,
				},
				RepoRoot:       workDir,
				WorkDir:        workDir,
				TempDir:        reviewTmpDir,
				Command:        e.binary,
				Args:           piArgs,
				Env:            cmdEnv,
				ReadOnlyRepo:   true,
				DisallowRWExec: true,
			})
			if prepErr != nil {
				releaseFn()
				return nil, fmt.Errorf("prepare landlock sandbox for direct review: %w", prepErr)
			}
		} else if req.EnforceScope || len(req.WritablePaths) > 0 {
			repoRoot := repoRootForWorkDir(e.workspaceRoot, workDir)
			dispatchTmpDir, mkErr := os.MkdirTemp("", "workspace-mcp-dispatch-tmp-*")
			if mkErr != nil {
				return nil, fmt.Errorf("create direct scoped dispatch temp dir: %w", mkErr)
			}
			releaseFn = func() { _ = os.RemoveAll(dispatchTmpDir) }
			cmdEnv = security.MergeEnvPairs(cmdEnv, []string{"HOME=" + dispatchTmpDir})

			var rwDirs []string
			if len(req.WritablePaths) > 0 {
				rwDirs = DeriveLandlockRWDirsWithDenied(repoRoot, req.WritablePaths, req.DeniedPaths)
			}
			for _, extraRW := range req.ExtraRWPaths {
				if trimmed := strings.TrimSpace(extraRW); trimmed != "" {
					rwDirs = append(rwDirs, trimmed)
				}
			}
			if sd := e.dispatchSessionDir(workDir); sd != "" {
				if mkErr := os.MkdirAll(sd, 0o700); mkErr != nil {
					releaseFn()
					return nil, fmt.Errorf("create subagent session_dir %q: %w", sd, mkErr)
				}
				rwDirs = append(rwDirs, sd)
			}
			var extraRO []string
			if nodePath, lookErr := exec.LookPath("node"); lookErr == nil && nodePath != "" {
				extraRO = append(extraRO, nodePath)
			}
			for _, extraROExec := range req.ExtraROExecPaths {
				if trimmed := strings.TrimSpace(extraROExec); trimmed != "" {
					extraRO = append(extraRO, trimmed)
				}
			}
			var prepErr error
			cmd, prepErr = security.PrepareLandlockCommand(ctx, security.LandlockCommandRequest{
				Config: security.SandboxConfig{
					Mode:         security.SandboxLandlock,
					ExtraROPaths: extraRO,
					ExtraRWPaths: rwDirs,
				},
				RepoRoot:       repoRoot,
				WorkDir:        workDir,
				TempDir:        dispatchTmpDir,
				Command:        e.binary,
				Args:           piArgs,
				Env:            security.MergeEnvPairs(cmdEnv, req.ExtraEnv),
				ReadOnlyRepo:   true,
				DisallowRWExec: true,
			})
			if prepErr != nil {
				releaseFn()
				return nil, fmt.Errorf("prepare landlock sandbox for role-scoped dispatch: %w", prepErr)
			}
		} else {
			repoRoot := repoRootForWorkDir(e.workspaceRoot, workDir)
			dispatchTmpDir, mkErr := os.MkdirTemp("", "workspace-mcp-dispatch-tmp-*")
			if mkErr != nil {
				return nil, fmt.Errorf("create direct dispatch temp dir: %w", mkErr)
			}
			releaseFn = func() { _ = os.RemoveAll(dispatchTmpDir) }
			cmdEnv = security.MergeEnvPairs(cmdEnv, []string{"HOME=" + dispatchTmpDir})

			var rwDirs []string
			for _, extraRW := range req.ExtraRWPaths {
				if trimmed := strings.TrimSpace(extraRW); trimmed != "" {
					rwDirs = append(rwDirs, trimmed)
				}
			}
			if sd := e.dispatchSessionDir(workDir); sd != "" {
				if mkErr := os.MkdirAll(sd, 0o700); mkErr != nil {
					releaseFn()
					return nil, fmt.Errorf("create subagent session_dir %q: %w", sd, mkErr)
				}
				rwDirs = append(rwDirs, sd)
			}
			var extraRO []string
			if nodePath, lookErr := exec.LookPath("node"); lookErr == nil && nodePath != "" {
				extraRO = append(extraRO, nodePath)
			}
			for _, extraROExec := range req.ExtraROExecPaths {
				if trimmed := strings.TrimSpace(extraROExec); trimmed != "" {
					extraRO = append(extraRO, trimmed)
				}
			}
			var prepErr error
			//Why: Match the review and role-scoped branches by failing closed with SandboxLandlock
			// so write-capable direct dispatch cannot silently downgrade to unsandboxed execution on Linux.
			cmd, prepErr = security.PrepareLandlockCommand(ctx, security.LandlockCommandRequest{
				Config: security.SandboxConfig{
					Mode:         security.SandboxLandlock,
					ExtraROPaths: extraRO,
					ExtraRWPaths: rwDirs,
				},
				RepoRoot:       repoRoot,
				WorkDir:        workDir,
				TempDir:        dispatchTmpDir,
				Command:        e.binary,
				Args:           piArgs,
				Env:            security.MergeEnvPairs(cmdEnv, req.ExtraEnv),
				ReadOnlyRepo:   false,
				DisallowRWExec: true,
			})
			if prepErr != nil {
				releaseFn()
				return nil, fmt.Errorf("prepare landlock sandbox for direct dispatch: %w", prepErr)
			}
		}
		cmd.Stdin = strings.NewReader(req.Prompt)
		procutil.ConfigureManagedProcessGroup(cmd)

		reaped := &procutil.ReapGuard{}
		cancel := func() {
			//Why: Serialize PGID signaling with MarkReaped()/ClosePin() under ReapGuard so a
			// concurrent Cancel() can still tear down env-scrubbed same-PGID descendants while
			// pinned, without ever signaling a recycled PID/PGID after ClosePin()/MarkReaped().
			reaped.DoIfNotReaped(func() {
				procutil.KillProcessGroupOrProcess(cmd, syscall.SIGKILL)
			})
			//Why: Always sweep tagged descendants idempotently even after MarkReaped()
			// so setsid()-detached children cannot mutate the repo after rollback.
			_ = procutil.KillTaggedProcesses(subagentRunIDEnv, runID, syscall.SIGKILL)
		}
		return &PreparedCommand{
			Cmd:     cmd,
			RunID:   runID,
			Release: releaseFn,
			Cancel:  cancel,
			reaped:  reaped,
		}, nil
	}

	repoRoot := repoRootForWorkDir(e.workspaceRoot, workDir)

	// ModeReview: run in a dedicated ephemeral --read-only container mounting ONLY repoRoot as :ro.
	if req.Mode == ModeReview {
		reviewContainer := fmt.Sprintf("%s-review-%s", e.containerName, runID)
		runArgs := []string{
			"run", "--rm", "-i",
			"--name", reviewContainer,
			"--label", "workspace-mcp.managed=true",
			"--label", "workspace-mcp.role=subagent-review",
		}
		runArgs = append(runArgs, e.dockerSecurityArgs()...)
		runArgs = append(runArgs,
			"--read-only",
			"--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=256m",
			"-v", repoRoot+":"+repoRoot+":ro",
			"-w", workDir,
			"-e", "HOME=/tmp",
		)
		runEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
		runEnv = append(runEnv, baseEnv...)
		for _, k := range e.apiKeyNames {
			runArgs = append(runArgs, "-e", k)
			runEnv = append(runEnv, k+"="+e.apiKeyVals[k])
		}
		runArgs = append(runArgs, "--entrypoint", e.binary, strings.TrimSpace(e.cfg.DockerImage))
		runArgs = append(runArgs, piArgs...)

		cmd := exec.CommandContext(ctx, e.dockerBinary, runArgs...)
		cmd.Stdin = strings.NewReader(req.Prompt)
		cmd.Env = runEnv
		procutil.ConfigureManagedProcessGroup(cmd)

		var cancelOnce sync.Once
		reaped := &procutil.ReapGuard{}
		cancel := func() {
			cancelOnce.Do(func() {
				reaped.DoIfNotReaped(func() {
					procutil.KillProcessGroupOrProcess(cmd, syscall.SIGKILL)
				})
				e.forceRemoveDockerContainer(reviewContainer, baseEnv)
			})
		}
		return &PreparedCommand{
			Cmd:     cmd,
			RunID:   runID,
			Release: func() {},
			Cancel:  cancel,
			reaped:  reaped,
		}, nil
	}

	// Scoped ModeDispatch: run in a dedicated ephemeral per-run container so no detached
	// background process can survive past main process exit and bypass EnforceWritePolicy.
	if req.EnforceScope || len(req.WritablePaths) > 0 {
		scopedContainer := fmt.Sprintf("%s-dispatch-%s-%s", e.containerName, shortRepoHash(repoRoot), runID)
		runArgs := []string{
			"run", "--rm", "-i",
			"--name", scopedContainer,
			"--label", "workspace-mcp.managed=true",
			"--label", "workspace-mcp.role=subagent-dispatch-scoped",
		}
		runArgs = append(runArgs, e.dockerSecurityArgs()...)
		if repoRoot != "" {
			runArgs = append(runArgs, buildScopedDockerRepoMountsWithDenied(repoRoot, req.WritablePaths, req.DeniedPaths)...)
		}
		if sd := e.dispatchSessionDir(repoRoot); sd != "" {
			if err := os.MkdirAll(sd, 0o700); err != nil {
				return nil, fmt.Errorf("create per-repo subagent session_dir %q: %w", sd, err)
			}
			runArgs = append(runArgs, "-v", sd+":"+sd+":rw")
		}
		runArgs = append(runArgs, "-w", workDir)
		runEnv := make([]string, 0, len(baseEnv)+len(e.apiKeyNames))
		runEnv = append(runEnv, baseEnv...)
		for _, k := range e.apiKeyNames {
			runArgs = append(runArgs, "-e", k)
			runEnv = append(runEnv, k+"="+e.apiKeyVals[k])
		}
		runArgs, runEnv = appendDockerEnv(runArgs, runEnv, req.ExtraEnv)
		runArgs = append(runArgs, "--entrypoint", e.binary, strings.TrimSpace(e.cfg.DockerImage))
		runArgs = append(runArgs, piArgs...)

		cmd := exec.CommandContext(ctx, e.dockerBinary, runArgs...)
		cmd.Stdin = strings.NewReader(req.Prompt)
		cmd.Env = runEnv
		procutil.ConfigureManagedProcessGroup(cmd)

		var cancelOnce sync.Once
		reaped := &procutil.ReapGuard{}
		cancel := func() {
			cancelOnce.Do(func() {
				reaped.DoIfNotReaped(func() {
					procutil.KillProcessGroupOrProcess(cmd, syscall.SIGKILL)
				})
				e.forceRemoveDockerContainer(scopedContainer, baseEnv)
			})
		}
		return &PreparedCommand{
			Cmd:     cmd,
			RunID:   runID,
			Release: func() {},
			Cancel:  cancel,
			reaped:  reaped,
		}, nil
	}

	// ModeDispatch: per-repo hardened managed container mounting ONLY repoRoot as :rw.
	dispatchContainer := fmt.Sprintf("%s-dispatch-%s", e.containerName, shortRepoHash(repoRoot))
	e.mu.Lock()
	mc := e.containers[dispatchContainer]
	if mc == nil {
		mc = &managedContainer{name: dispatchContainer, repoRoot: repoRoot}
		e.containers[dispatchContainer] = mc
	}
	mc.activeRuns++
	mc.lastUsed = time.Now()
	e.mu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			e.mu.Lock()
			if cur := e.containers[dispatchContainer]; cur != nil {
				if cur.activeRuns > 0 {
					cur.activeRuns--
				}
				cur.lastUsed = time.Now()
			}
			e.mu.Unlock()
		})
	}

	if err := e.ensureDispatchDockerContainer(ctx, dispatchContainer, repoRoot, baseEnv); err != nil {
		release()
		return nil, err
	}

	// Record the container-side PID via POSIX sh before `exec "$@"` replaces sh with pi
	// (preserving stdin, stdout, stderr, and exit code under the exact same PID).
	pidFile := "/tmp/ws-pi-" + runID + ".pid"
	execArgs := make([]string, 0, len(piArgs)+13+len(req.ExtraEnv)*2)
	execArgs = append(execArgs, "exec", "-i", "-w", workDir, "-e", "WORKSPACE_MCP_RUN_ID="+runID)
	execEnv := make([]string, 0, len(baseEnv)+len(req.ExtraEnv))
	execEnv = append(execEnv, baseEnv...)
	execArgs, execEnv = appendDockerEnv(execArgs, execEnv, req.ExtraEnv)
	execArgs = append(execArgs, dispatchContainer,
		"sh", "-c", `printf '%s\n' "$$" > "$1"; shift; exec "$@"`, "_", pidFile, e.binary,
	)
	execArgs = append(execArgs, piArgs...)

	cmd := exec.CommandContext(ctx, e.dockerBinary, execArgs...)
	cmd.Stdin = strings.NewReader(req.Prompt)
	cmd.Env = execEnv
	procutil.ConfigureManagedProcessGroup(cmd)

	var cancelOnce sync.Once
	reaped := &procutil.ReapGuard{}
	cancel := func() {
		cancelOnce.Do(func() {
			reaped.DoIfNotReaped(func() {
				procutil.KillProcessGroupOrProcess(cmd, syscall.SIGKILL)
			})
			e.killDockerRun(dispatchContainer, pidFile, runID, baseEnv)
		})
	}

	return &PreparedCommand{
		Cmd:     cmd,
		RunID:   runID,
		Release: release,
		Cancel:  cancel,
		reaped:  reaped,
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
	unregisterRun := e.registerActiveRun(cancel)
	defer unregisterRun()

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
	//Why: Pin the leader PID via pidfd inside prep's ReapGuard before spawning
	// cmd.Wait() so Cancel() can safely kill same-PGID descendants until ClosePin().
	pinned := prep.PinProcessGroup()
	defer prep.ClosePin()

	var leaderExited atomic.Bool
	waitDone := make(chan error, 1)
	go func() {
		if !pinned {
			if procutil.WaitBeforeReap(cmd) {
				//Why: Without a pidfd pin, quiesce any lingering same-PGID descendants
				// (including env-scrubbed children) while the leader is still an un-reaped
				// zombie before MarkReaped() + cmd.Wait() reaps it.
				prep.Cancel()
				leaderExited.Store(true)
				prep.MarkReaped()
			} else if procutil.OSProcessKillSafeAfterReap() {
				//Why: When WaitBeforeReap is unavailable on platforms with race-free
				// os.Process.Kill() (Windows HANDLE / Linux waitid), mark reaped before
				// cmd.Wait() so cancellation falls back to cmd.Process.Kill() safely.
				prep.MarkReaped()
			}
			//Why: On platforms without WaitBeforeReap and without race-free post-reap
			// os.Process.Kill() (e.g. Darwin/BSD kqueue failure or Solaris/AIX), leave
			// prep unmarked until cmd.Wait() returns so execCtx.Done() can still kill
			// a live child via prep.Cancel() instead of hanging until natural exit.
		}
		err := cmd.Wait()
		prep.MarkReaped()
		waitDone <- err
	}()

	var waitErr error
	canceled := false
	select {
	case waitErr = <-waitDone:
	case <-execCtx.Done():
		canceled = true
		prep.Cancel()
		//Why: Never call cmd.Process.Kill() after WaitBeforeReap confirmed leader exit
		// or on platforms without race-free post-reap os.Process.Kill (Darwin/BSD wait_unimp.go).
		if !pinned && !leaderExited.Load() && procutil.OSProcessKillSafeAfterReap() && cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		waitErr = <-waitDone
	}
	// Always quiesce any lingering host/container processes on completion (idempotent).
	prep.Cancel()

	duration := time.Since(start)
	exitCode := procutil.ExtractExitCode(cmd, waitErr)
	//Why: Mirror procutil.WaitWithContext so a clean exit-0 (including ErrWaitDelay
	// after leader exit-0) racing execCtx deadline expiry is never misclassified as timed out.
	timedOut := canceled && errors.Is(execCtx.Err(), context.DeadlineExceeded) &&
		waitErr != nil && (!errors.Is(waitErr, exec.ErrWaitDelay) || exitCode != 0)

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

func (e *Engine) forceRemoveDockerContainer(containerName string, baseEnv []string) {
	if e == nil || e.runtime != "docker" || strings.TrimSpace(containerName) == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rmCmd := exec.CommandContext(ctx, e.dockerBinary, "rm", "-f", containerName)
	rmCmd.Env = baseEnv
	_ = rmCmd.Run()
}

func (e *Engine) killDockerRun(containerName, pidFile, runID string, baseEnv []string) {
	if e == nil || e.runtime != "docker" || strings.TrimSpace(containerName) == "" || (strings.TrimSpace(pidFile) == "" && strings.TrimSpace(runID) == "") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cleanupScript := `
pid_file="$1"
tag="$2"
pid=""
if [ -n "$pid_file" ]; then
  pid=$(cat "$pid_file" 2>/dev/null || true)
  rm -f "$pid_file"
fi
kill_tagged() {
  sig="$1"
  if [ -n "$pid" ]; then
    kill -"$sig" -- -"$pid" "$pid" 2>/dev/null || true
  fi
  if [ -n "$tag" ]; then
    for p in /proc/[0-9]*; do
      pnum="${p#/proc/}"
      if [ "$pnum" = "1" ] || [ "$pnum" = "$$" ]; then continue; fi
      if tr '\0' '\n' < "$p/environ" 2>/dev/null | grep -Fxq "WORKSPACE_MCP_RUN_ID=$tag"; then
        kill -"$sig" "$pnum" 2>/dev/null || true
      fi
    done
  fi
}
kill_tagged TERM
sleep 0.2
kill_tagged KILL
`
	killCmd := exec.CommandContext(ctx, e.dockerBinary,
		"exec", containerName,
		"sh", "-c", cleanupScript, "_", pidFile, runID,
	)
	killCmd.Env = baseEnv
	_ = killCmd.Run()
}

func (e *Engine) ensureDispatchDockerContainer(ctx context.Context, containerName, repoRoot string, baseEnv []string) error {
	e.containerMu.Lock()
	defer e.containerMu.Unlock()

	inspectCmd := exec.CommandContext(ctx, e.dockerBinary, "inspect", "-f", "{{.State.Running}}", containerName)
	inspectCmd.Env = baseEnv
	if out, err := inspectCmd.Output(); err == nil && strings.TrimSpace(string(out)) == "true" {
		e.mu.Lock()
		if mc := e.containers[containerName]; mc != nil {
			mc.running = true
			mc.lastUsed = time.Now()
		}
		e.mu.Unlock()
		return nil
	}

	// Remove any stopped/stale container with the same name before launching cleanly.
	rmCmd := exec.CommandContext(ctx, e.dockerBinary, "rm", "-f", containerName)
	rmCmd.Env = baseEnv
	_ = rmCmd.Run()

	runArgs := []string{
		"run", "-d",
		"--name", containerName,
		"--label", "workspace-mcp.managed=true",
		"--label", "workspace-mcp.role=subagent-dispatch",
	}
	runArgs = append(runArgs, e.dockerSecurityArgs()...)
	if repoRoot != "" {
		runArgs = append(runArgs, "-v", repoRoot+":"+repoRoot+":rw")
	}
	if sd := e.dispatchSessionDir(repoRoot); sd != "" {
		if err := os.MkdirAll(sd, 0o700); err != nil {
			return fmt.Errorf("create per-repo subagent session_dir %q: %w", sd, err)
		}
		runArgs = append(runArgs, "-v", sd+":"+sd+":rw")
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
		// Best-effort cleanup in case docker daemon created the container before ctx cancellation/error.
		cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
		cleanCmd := exec.CommandContext(cleanCtx, e.dockerBinary, "rm", "-f", containerName)
		cleanCmd.Env = baseEnv
		_ = cleanCmd.Run()
		cleanCancel()
		return fmt.Errorf("start subagent docker container %q: %w: %s", containerName, err, e.RedactString(strings.TrimSpace(string(out))))
	}

	e.mu.Lock()
	if mc := e.containers[containerName]; mc != nil {
		mc.running = true
		mc.lastUsed = time.Now()
	}
	e.mu.Unlock()
	return nil
}

// ReclaimIdle stops and removes any managed DinD dispatch subagent containers that have been
// idle longer than subagent.idle_ttl with no active runs.
func (e *Engine) ReclaimIdle(ctx context.Context, now time.Time) bool {
	if e == nil || e.runtime != "docker" || e.cfg.IdleTTL.Duration <= 0 {
		return false
	}

	// Fast path without blocking on containerMu when clearly nothing is reclaimable.
	e.mu.Lock()
	hasCandidate := false
	for _, mc := range e.containers {
		if mc.running && mc.activeRuns == 0 && !mc.lastUsed.IsZero() && now.Sub(mc.lastUsed) >= e.cfg.IdleTTL.Duration {
			hasCandidate = true
			break
		}
	}
	e.mu.Unlock()
	if !hasCandidate {
		return false
	}

	// Serialize against ensureDispatchDockerContainer so a new run cannot inspect & exec
	// against a container that is mid-removal.
	e.containerMu.Lock()
	defer e.containerMu.Unlock()

	var toRemove []string
	e.mu.Lock()
	for name, mc := range e.containers {
		if mc.running && mc.activeRuns == 0 && !mc.lastUsed.IsZero() && now.Sub(mc.lastUsed) >= e.cfg.IdleTTL.Duration {
			toRemove = append(toRemove, name)
		}
	}
	e.mu.Unlock()

	if len(toRemove) == 0 {
		return false
	}

	baseEnv := e.output.FilterEnv(os.Environ())
	reclaimedAny := false
	for _, name := range toRemove {
		rmCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		rmCmd := exec.CommandContext(rmCtx, e.dockerBinary, "rm", "-f", name)
		rmCmd.Env = baseEnv
		err := rmCmd.Run()
		cancel()
		if err != nil {
			slog.Warn("failed to remove idle subagent docker container; will retry on next sweep", "container", name, "error", err)
			continue
		}
		e.mu.Lock()
		if mc := e.containers[name]; mc != nil {
			mc.running = false
			if mc.activeRuns == 0 {
				delete(e.containers, name)
			}
		}
		e.mu.Unlock()
		reclaimedAny = true
	}
	return reclaimedAny
}

func (e *Engine) registerActiveRun(cancel context.CancelFunc) func() {
	e.activeMu.Lock()
	if e.activeCancels == nil {
		e.activeCancels = make(map[uint64]context.CancelFunc)
	}
	e.activeSeq++
	id := e.activeSeq
	e.activeCancels[id] = cancel
	e.activeWG.Add(1)
	e.activeMu.Unlock()
	return func() {
		e.activeMu.Lock()
		delete(e.activeCancels, id)
		e.activeMu.Unlock()
		e.activeWG.Done()
	}
}

// CancelActiveRuns cancels all in-flight synchronous Engine.Run executions (such as /v1/review).
func (e *Engine) CancelActiveRuns() {
	if e == nil {
		return
	}
	e.activeMu.Lock()
	cancels := make([]context.CancelFunc, 0, len(e.activeCancels))
	for _, fn := range e.activeCancels {
		cancels = append(cancels, fn)
	}
	e.activeMu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

// Shutdown cancels all in-flight synchronous runs, waits for their cleanup, and
// stops/removes all managed DinD dispatch subagent containers (if any).
func (e *Engine) Shutdown() {
	if e == nil {
		return
	}
	e.CancelActiveRuns()
	e.activeWG.Wait()
	if e.runtime != "docker" {
		return
	}
	e.containerMu.Lock()
	defer e.containerMu.Unlock()

	var toRemove []string
	e.mu.Lock()
	for name, mc := range e.containers {
		mc.running = false
		toRemove = append(toRemove, name)
		delete(e.containers, name)
	}
	e.mu.Unlock()

	if len(toRemove) == 0 {
		return
	}
	baseEnv := e.output.FilterEnv(os.Environ())
	for _, name := range toRemove {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		rmCmd := exec.CommandContext(ctx, e.dockerBinary, "rm", "-f", name)
		rmCmd.Env = baseEnv
		_ = rmCmd.Run()
		cancel()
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

// buildScopedDockerRepoMounts builds Docker -v mount flags for role-scoped dispatch.
// Mirroring direct-mode Landlock confinement, the repository root is mounted read-only
// and only concrete writable directories derived from writableGlobs are overlaid :rw.
// When a top-level file glob requires the repository root itself to be :rw, .git and
// pre-existing skipped dependency directories are overlaid :ro so they cannot be poisoned.
func buildScopedDockerRepoMounts(repoRoot string, writableGlobs []string) []string {
	return buildScopedDockerRepoMountsWithDenied(repoRoot, writableGlobs, nil)
}

func buildScopedDockerRepoMountsWithDenied(repoRoot string, writableGlobs, deniedGlobs []string) []string {
	cleanRoot := filepath.Clean(repoRoot)
	realRoot, err := filepath.EvalSymlinks(cleanRoot)
	if err != nil {
		realRoot = cleanRoot
	}
	rwDirs := DeriveLandlockRWDirsWithDenied(cleanRoot, writableGlobs, deniedGlobs)
	rootWritable := false
	for _, d := range rwDirs {
		if filepath.Clean(d) == cleanRoot || filepath.Clean(d) == realRoot {
			rootWritable = true
			break
		}
	}
	deniedOverlays := deriveConcreteDeniedPaths(cleanRoot, deniedGlobs)
	seenRO := make(map[string]struct{}, len(deniedOverlays)+4)
	appendRO := func(args []string, p string) []string {
		cp := filepath.Clean(p)
		if _, ok := seenRO[cp]; ok {
			return args
		}
		seenRO[cp] = struct{}{}
		return append(args, "-v", cp+":"+cp+":ro")
	}
	if !rootWritable {
		args := []string{"-v", cleanRoot + ":" + cleanRoot + ":ro"}
		for _, d := range rwDirs {
			args = append(args, "-v", d+":"+d+":rw")
		}
		for _, dp := range deniedOverlays {
			args = appendRO(args, dp)
		}
		return args
	}

	args := []string{"-v", cleanRoot + ":" + cleanRoot + ":rw"}
	for _, protected := range []string{".git", "node_modules", "vendor", ".venv"} {
		if protected != ".git" && matchesRoleAnyGlob(protected, writableGlobs) && !matchesRoleAnyGlob(protected, deniedGlobs) {
			continue
		}
		p := filepath.Join(cleanRoot, protected)
		if info, lerr := os.Lstat(p); lerr == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			args = appendRO(args, p)
		}
	}
	for _, dp := range deniedOverlays {
		args = appendRO(args, dp)
	}
	return args
}

// appendDockerEnv passes only `-e NAME` in Docker CLI arguments and supplies `NAME=VALUE`
// through the docker process environment so secrets (such as bridge bearer tokens) never
// appear in process argv (/proc/<pid>/cmdline).
func appendDockerEnv(args, env, extraEnv []string) ([]string, []string) {
	for _, kv := range extraEnv {
		k, _, hasEq := strings.Cut(kv, "=")
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		args = append(args, "-e", k)
		if hasEq {
			env = append(env, kv)
		}
	}
	return args, env
}
