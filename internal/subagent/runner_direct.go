package subagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unicode"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/safefs"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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
		if len(parts) >= 3 && strings.HasPrefix(parts[1], "ws_") {
			return filepath.Join(cleanWS, parts[0], parts[1], parts[2])
		}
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
	//Why: Use 128 bits (32 hex chars) instead of 32 bits to prevent cross-repo
	// session-directory or managed Docker container name collisions.
	return hex.EncodeToString(sum[:16])
}

// sanitizeDirectSubagentEnv filters host environment variables for direct-runtime
// subagents using a strict allowlist so non-keyword credential carriers
// (SSH_AUTH_SOCK, DOCKER_HOST, DOCKER_CONFIG, GIT_ASKPASS, KUBECONFIG, etc.)
// and proxy URLs containing embedded userinfo are never inherited.
// Why: OutputProcessor.FilterEnv only strips variables matching keyword/exact-name
// redaction lists; direct-runtime subagents run on the host and must match Docker
// mode's boundary where only safe runtime basics plus configured api_key_envs
// (and isolated HOME) are exposed.
func sanitizeDirectSubagentEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := entry[:eq]
		val := entry[eq+1:]
		upper := strings.ToUpper(key)
		if isDirectSubagentProxyEnv(upper) {
			if sanitized, ok := sanitizeDirectProxyEnvValue(val); ok {
				out = append(out, key+"="+sanitized)
			}
			continue
		}
		if validated, ok := sanitizeDirectEntrypointEnv(upper, val); ok {
			out = append(out, key+"="+validated)
			continue
		}
		if isAllowedDirectSubagentEnv(upper) {
			out = append(out, entry)
		}
	}
	return out
}

func isDirectSubagentProxyEnv(upperName string) bool {
	switch upperName {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY":
		return true
	default:
		return false
	}
}

func sanitizeDirectProxyEnvValue(val string) (string, bool) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || strings.Contains(trimmed, "@") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User != nil {
		return "", false
	}
	return trimmed, true
}

func isAllowedDirectSubagentEnv(upperName string) bool {
	switch upperName {
	case "PATH", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "TEMP", "TMP",
		"LANG", "LANGUAGE", "TZ", "NO_COLOR", "FORCE_COLOR", "CI", "NO_PROXY",
		"LC_ALL", "LC_COLLATE", "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY",
		"LC_NUMERIC", "LC_TIME", "LC_ADDRESS", "LC_IDENTIFICATION",
		"LC_MEASUREMENT", "LC_NAME", "LC_PAPER", "LC_TELEPHONE":
		return true
	default:
		return false
	}
}

// sanitizeDirectEntrypointEnv validates the exact entrypoint-generated shapes of
// high-risk loader and Node.js runtime variables before forwarding them to direct
// Landlock-confined subagents.
// Why: Forwarding raw LD_PRELOAD or NODE_OPTIONS would allow ambient shared-object
// injection into the Landlock helper or arbitrary --require/--import code execution.
func sanitizeDirectEntrypointEnv(upperName, val string) (string, bool) {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return "", false
	}
	switch upperName {
	case "LD_PRELOAD":
		//Why: glibc ld.so splits LD_PRELOAD on both ':' and ASCII whitespace
		// (space/tab). Reject any embedded control/whitespace trick by splitting
		// on ':' and unicode.IsSpace, validating every token, and rejoining with ':'.
		if strings.ContainsAny(trimmed, " \t\r\n") {
			return "", false
		}
		parts := strings.FieldsFunc(trimmed, func(r rune) bool {
			return r == ':' || unicode.IsSpace(r)
		})
		if len(parts) == 0 {
			return "", false
		}
		for _, p := range parts {
			if !isTrustedNSSWrapperLibraryPath(p) {
				return "", false
			}
		}
		return strings.Join(parts, ":"), true
	case "NODE_OPTIONS":
		tokens := strings.Fields(trimmed)
		if len(tokens) == 0 {
			return "", false
		}
		for _, tok := range tokens {
			if !strings.HasPrefix(tok, "--v8-pool-size=") {
				return "", false
			}
			if !isBoundedPositiveInt(strings.TrimPrefix(tok, "--v8-pool-size="), 1, 128) {
				return "", false
			}
		}
		return strings.Join(tokens, " "), true
	case "UV_THREADPOOL_SIZE":
		if !isBoundedPositiveInt(trimmed, 1, 128) {
			return "", false
		}
		return trimmed, true
	case "NSS_WRAPPER_PASSWD":
		if !isExpectedNSSWrapperFilePath(trimmed, "passwd", os.Getuid()) {
			return "", false
		}
		return trimmed, true
	case "NSS_WRAPPER_GROUP":
		if !isExpectedNSSWrapperFilePath(trimmed, "group", os.Getuid()) {
			return "", false
		}
		return trimmed, true
	default:
		return "", false
	}
}

func isTrustedNSSWrapperLibraryPath(p string) bool {
	if p == "" || !strings.HasPrefix(p, "/") || filepath.Clean(p) != p {
		return false
	}
	for _, r := range p {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	//Why: Match all trusted system library prefixes probed by docker-entrypoint.sh
	// (including /usr/lib64 and /lib64 on RPM-family images).
	trustedPrefix := strings.HasPrefix(p, "/usr/lib/") ||
		strings.HasPrefix(p, "/usr/lib64/") ||
		strings.HasPrefix(p, "/lib/") ||
		strings.HasPrefix(p, "/lib64/") ||
		strings.HasPrefix(p, "/usr/local/lib/")
	if !trustedPrefix {
		return false
	}
	base := filepath.Base(p)
	return base == "libnss_wrapper.so" || strings.HasPrefix(base, "libnss_wrapper.so.")
}

func isBoundedPositiveInt(s string, minVal, maxVal int) bool {
	if len(s) == 0 || len(s) > 4 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= minVal && n <= maxVal
}

func isExpectedNSSWrapperFilePath(p, expectedBase string, uid int) bool {
	if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	if filepath.Base(p) != expectedBase {
		return false
	}
	parentDir := filepath.Dir(p)
	prefix := fmt.Sprintf("workspace-mcp-nss-%d.", uid)
	if !strings.HasPrefix(filepath.Base(parentDir), prefix) {
		return false
	}
	grandParent := filepath.Dir(parentDir)
	tmpDir := filepath.Clean(os.TempDir())
	return grandParent == "/tmp" || grandParent == tmpDir
}

// stageDirectNSSWrapperFiles copies validated NSS_WRAPPER_PASSWD and
// NSS_WRAPPER_GROUP files into the subagent's ephemeral tempDir and rewrites
// the env entries to point at the copied files.
// Why: Landlock grants read/write access to tempDir without exposing /tmp, so
// staging copies inside tempDir lets libnss_wrapper resolve arbitrary UID:GID
// inside the sandbox while closing any TOCTOU window on the original /tmp files.
func copyNSSWrapperFile(srcPath, tempDir, dstName string) (string, bool) {
	const maxNSSFileBytes = 64 * 1024
	if srcPath == "" {
		return "", false
	}
	//Why: Anchor at the parent of the workspace-mcp-nss-<uid>.* dir (/tmp or
	// os.TempDir()) so OpenRegularNoFollowOwnedByCurrentUID rejects a symlinked
	// workspace-mcp-nss-* directory and verifies its UID/0700 ownership.
	f, info, err := safefs.OpenRegularNoFollowOwnedByCurrentUID(filepath.Dir(filepath.Dir(srcPath)), srcPath)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	if info.Size() > maxNSSFileBytes {
		return "", false
	}
	data, err := io.ReadAll(io.LimitReader(f, maxNSSFileBytes+1))
	if err != nil || len(data) > maxNSSFileBytes {
		return "", false
	}
	dstPath := filepath.Join(tempDir, dstName)
	if err := os.WriteFile(dstPath, data, 0o400); err != nil {
		return "", false
	}
	return dstPath, true
}

func stageDirectNSSWrapperFiles(env []string, tempDir string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			out = append(out, entry)
			continue
		}
		key, val := entry[:eq], entry[eq+1:]
		switch strings.ToUpper(key) {
		case "NSS_WRAPPER_PASSWD":
			if staged, ok := copyNSSWrapperFile(val, tempDir, "nss_passwd"); ok {
				out = append(out, key+"="+staged)
			}
		case "NSS_WRAPPER_GROUP":
			if staged, ok := copyNSSWrapperFile(val, tempDir, "nss_group"); ok {
				out = append(out, key+"="+staged)
			}
		default:
			out = append(out, entry)
		}
	}
	return out
}

func (e *Engine) prepareDirectCommand(
	ctx context.Context,
	req RunRequest,
	workDir, driverBin string,
	driverArgs, baseEnv []string,
	runID string,
) (*PreparedCommand, error) {
	safeBaseEnv := sanitizeDirectSubagentEnv(baseEnv)
	cmdEnv := make([]string, 0, len(safeBaseEnv)+len(e.apiKeyNames)+2)
	cmdEnv = append(cmdEnv, safeBaseEnv...)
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
		cmdEnv = stageDirectNSSWrapperFiles(cmdEnv, reviewTmpDir)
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
			Command:        driverBin,
			Args:           driverArgs,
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
		cmdEnv = stageDirectNSSWrapperFiles(cmdEnv, dispatchTmpDir)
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
			Command:        driverBin,
			Args:           driverArgs,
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
		cmdEnv = stageDirectNSSWrapperFiles(cmdEnv, dispatchTmpDir)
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
			Command:        driverBin,
			Args:           driverArgs,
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
		//Why: Serialize PGID signaling with MarkReaped() under ReapGuard so Cancel()
		// tears down env-scrubbed same-PGID descendants strictly before reap and never
		// signals a potentially recycled PID/PGID after MarkReaped().
		reaped.DoIfNotReaped(func() {
			procutil.KillProcessGroupOrProcessGuarded(cmd, syscall.SIGKILL, reaped.SafePostReapKill())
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
