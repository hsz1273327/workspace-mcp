//go:build linux

package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// Linux kernel UAPI Landlock syscall numbers (identical across amd64, arm64, 386, arm, riscv64).
const (
	sysLandlockCreateRuleset = 444
	sysLandlockAddRule       = 445
	sysLandlockRestrictSelf  = 446

	landlockCreateRulesetVersion = 1 << 0
	landlockRulePathBeneath      = 1

	prSetNoNewPrivs = 38
	oPath           = 0x200000 // O_PATH on Linux
)

// Landlock filesystem access flags (Linux UAPI include/uapi/linux/landlock.h).
const (
	landlockAccessFSExecute    uint64 = 1 << 0
	landlockAccessFSWriteFile  uint64 = 1 << 1
	landlockAccessFSReadFile   uint64 = 1 << 2
	landlockAccessFSReadDir    uint64 = 1 << 3
	landlockAccessFSRemoveDir  uint64 = 1 << 4
	landlockAccessFSRemoveFile uint64 = 1 << 5
	landlockAccessFSMakeChar   uint64 = 1 << 6
	landlockAccessFSMakeDir    uint64 = 1 << 7
	landlockAccessFSMakeReg    uint64 = 1 << 8
	landlockAccessFSMakeSock   uint64 = 1 << 9
	landlockAccessFSMakeFifo   uint64 = 1 << 10
	landlockAccessFSMakeBlock  uint64 = 1 << 11
	landlockAccessFSMakeSym    uint64 = 1 << 12
	landlockAccessFSRefer      uint64 = 1 << 13 // ABI v2 (Linux 5.19+)
	landlockAccessFSTruncate   uint64 = 1 << 14 // ABI v3 (Linux 6.2+)
)

// Landlock network access and IPC scoping flags (Linux UAPI include/uapi/linux/landlock.h).
const (
	landlockAccessNetBindTCP    uint64 = 1 << 0 // ABI v4 (Linux 6.7+)
	landlockAccessNetConnectTCP uint64 = 1 << 1 // ABI v4 (Linux 6.7+)

	landlockScopeAbstractUnixSocket uint64 = 1 << 0 // ABI v6 (Linux 6.12+)
	landlockScopeSignal             uint64 = 1 << 1 // ABI v6 (Linux 6.12+)
)

const (
	landlockFSABIV1 uint64 = landlockAccessFSExecute |
		landlockAccessFSWriteFile |
		landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeChar |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSock |
		landlockAccessFSMakeFifo |
		landlockAccessFSMakeBlock |
		landlockAccessFSMakeSym

	// Flags valid for non-directory (regular file / char device) Landlock rules.
	landlockFileCompatibleMask uint64 = landlockAccessFSExecute |
		landlockAccessFSWriteFile |
		landlockAccessFSReadFile |
		landlockAccessFSTruncate

	landlockRWDirAccess uint64 = landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSWriteFile |
		landlockAccessFSRemoveDir |
		landlockAccessFSRemoveFile |
		landlockAccessFSMakeDir |
		landlockAccessFSMakeReg |
		landlockAccessFSMakeSym |
		landlockAccessFSRefer |
		landlockAccessFSTruncate

	landlockROExecDirAccess uint64 = landlockAccessFSReadFile |
		landlockAccessFSReadDir |
		landlockAccessFSExecute

	landlockRODirAccess uint64 = landlockAccessFSReadFile |
		landlockAccessFSReadDir

	landlockDevRWFileAccess uint64 = landlockAccessFSReadFile |
		landlockAccessFSWriteFile |
		landlockAccessFSTruncate
)

type landlockRulesetAttr struct {
	handledAccessFS  uint64
	handledAccessNet uint64 // ABI v4 (Linux 6.7+)
	scoped           uint64 // ABI v6 (Linux 6.12+)
}

type landlockPathBeneathAttr struct {
	allowedAccess uint64
	parentFd      int32
	_             int32
}

// LandlockABIVersion queries the running Linux kernel's Landlock ABI version.
// Returns 0 if Landlock is unavailable or disabled.
func LandlockABIVersion() int {
	r1, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		0,
		0,
		landlockCreateRulesetVersion,
	)
	if errno != 0 {
		return 0
	}
	return int(r1)
}

func handledAccessForABI(abi int) uint64 {
	mask := landlockFSABIV1
	if abi >= 2 {
		mask |= landlockAccessFSRefer
	}
	if abi >= 3 {
		mask |= landlockAccessFSTruncate
	}
	return mask
}

// buildLandlockRulesetAttr constructs the kernel ABI-appropriate landlock_ruleset_attr
// and exact struct byte size for landlock_create_ruleset:
//   - ABI v1..v3: handledAccessFS only (8 bytes)
//   - ABI v4..v5: + optional handledAccessNet (16 bytes)
//   - ABI v6+:    + automatic LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL (24 bytes)
func buildLandlockRulesetAttr(abi int, blockTCP bool) (landlockRulesetAttr, uintptr) {
	attr := landlockRulesetAttr{
		handledAccessFS: handledAccessForABI(abi),
	}
	size := unsafe.Offsetof(attr.handledAccessNet)
	if abi >= 4 {
		size = unsafe.Offsetof(attr.scoped)
		if blockTCP {
			attr.handledAccessNet = landlockAccessNetConnectTCP
		}
	}
	if abi >= 6 {
		size = unsafe.Sizeof(attr)
		attr.scoped = landlockScopeAbstractUnixSocket | landlockScopeSignal
	}
	return attr, size
}

// PrepareLandlockPython constructs an *exec.Cmd for control-plane python3 execution,
// applying Linux Landlock confinement unless explicitly opted out via
// execution.sandbox.mode: "off".
func PrepareLandlockPython(ctx context.Context, req LandlockPythonRequest) (*exec.Cmd, error) {
	return PrepareLandlockCommand(ctx, LandlockCommandRequest{
		Config:   req.Config,
		RepoRoot: req.RepoRoot,
		WorkDir:  req.WorkDir,
		TempDir:  req.TempDir,
		Command:  "python3",
		Args:     []string{"-c", req.Script},
		Env:      req.Env,
	})
}

// PrepareLandlockCommand constructs an *exec.Cmd for a control-plane DirectExecutor command
// (such as python3 or bash), applying Linux Landlock confinement unless explicitly
// opted out via execution.sandbox.mode: "off".
func PrepareLandlockCommand(ctx context.Context, req LandlockCommandRequest) (*exec.Cmd, error) {
	mode := req.Config.Mode
	if mode == "" {
		mode = SandboxLandlock
	}

	command := strings.TrimSpace(req.Command)
	if command == "" {
		return nil, errors.New("landlock command cannot be empty")
	}
	targetBin, err := exec.LookPath(command)
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(targetBin) {
		absBin, absErr := filepath.Abs(targetBin)
		if absErr != nil {
			return nil, fmt.Errorf("resolve absolute path for %q: %w", command, absErr)
		}
		targetBin = absBin
	}

	env := withTempDirEnv(req.Env, req.TempDir)

	if mode == SandboxOff {
		//Why: Silently running unsandboxed when block_tcp, read-only repo, or no-exec
		// confinement was requested would drop mandatory security boundaries (mirroring landlock_other.go).
		if req.Config.BlockTCPConnect || req.ReadOnlyRepo || req.DisallowRWExec {
			return nil, fmt.Errorf("linux landlock confinement (block_tcp=%t, read_only=%t, disallow_rw_exec=%t) cannot be enforced when execution.sandbox.mode is %q", req.Config.BlockTCPConnect, req.ReadOnlyRepo, req.DisallowRWExec, mode)
		}
		cmd := exec.CommandContext(ctx, targetBin, req.Args...)
		cmd.Dir = req.WorkDir
		cmd.Env = env
		return cmd, nil
	}

	abi := LandlockABIVersion()
	if abi < 1 {
		if mode == SandboxAuto {
			//Why: Fail closed on ABI=0 kernels when mandatory confinement flags cannot be enforced.
			if req.Config.BlockTCPConnect || req.ReadOnlyRepo || req.DisallowRWExec {
				return nil, fmt.Errorf("linux landlock confinement (block_tcp=%t, read_only=%t, disallow_rw_exec=%t) cannot be enforced on this kernel (ABI=0)", req.Config.BlockTCPConnect, req.ReadOnlyRepo, req.DisallowRWExec)
			}
			slog.Warn("Linux Landlock LSM unavailable on this kernel; running control-plane command without Landlock sandbox (execution.sandbox.mode=auto)",
				"command", command,
			)
			cmd := exec.CommandContext(ctx, targetBin, req.Args...)
			cmd.Dir = req.WorkDir
			cmd.Env = env
			return cmd, nil
		}
		return nil, errors.New(`linux landlock LSM is unavailable on this kernel (ABI=0); upgrade to Linux >= 5.13 or explicitly opt out via execution.sandbox.mode: "off" (or "auto")`)
	}

	if req.Config.BlockTCPConnect && abi < 4 {
		if mode == SandboxAuto {
			slog.Warn("Linux Landlock kernel ABI does not support TCP connect restriction (requires ABI >= 4 / Linux >= 6.7); continuing with filesystem Landlock only",
				"abi", abi,
				"command", command,
			)
		} else {
			return nil, fmt.Errorf(`linux landlock ABI=%d does not support outbound TCP connect restriction (requires ABI >= 4 / Linux >= 6.7); upgrade kernel, set execution.sandbox.block_tcp: false, or use execution.sandbox.mode: "auto"`, abi)
		}
	}

	selfExe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve workspace-mcp executable for landlock helper: %w", err)
	}

	spec := buildCommandLandlockSpec(targetBin, req, mode)
	rawSpec, err := json.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("marshal landlock exec spec: %w", err)
	}

	helperArgs := make([]string, 0, 3+len(req.Args))
	helperArgs = append(helperArgs, LandlockExecFlag, "--", command)
	helperArgs = append(helperArgs, req.Args...)
	cmd := exec.CommandContext(ctx, selfExe, helperArgs...)
	cmd.Dir = req.WorkDir
	cmd.Env = append(env, landlockSpecEnv+"="+string(rawSpec))
	return cmd, nil
}

func buildCommandLandlockSpec(targetBin string, req LandlockCommandRequest, mode SandboxMode) landlockExecSpec {
	rwPaths := make([]string, 0, 4+len(req.Config.ExtraRWPaths))
	appendResolved := func(dst []string, p string) []string {
		p = strings.TrimSpace(p)
		if p == "" {
			return dst
		}
		dst = append(dst, p)
		if real, err := filepath.EvalSymlinks(p); err == nil && real != "" && real != p {
			dst = append(dst, real)
		}
		return dst
	}

	if !req.ReadOnlyRepo {
		rwPaths = appendResolved(rwPaths, req.RepoRoot)
	}
	rwPaths = appendResolved(rwPaths, req.TempDir)
	cleanRepoRoot := filepath.Clean(strings.TrimSpace(req.RepoRoot))
	realRepoRoot := cleanRepoRoot
	if cleanRepoRoot != "" {
		if resolved, err := filepath.EvalSymlinks(cleanRepoRoot); err == nil && resolved != "" {
			realRepoRoot = filepath.Clean(resolved)
		}
	}
	optionalRWPaths := make([]string, 0, len(req.Config.ExtraRWPaths)*2)
	for _, extra := range req.Config.ExtraRWPaths {
		trimmed := strings.TrimSpace(extra)
		if trimmed == "" {
			continue
		}
		// Defense-in-depth: if an extra RW path lies under RepoRoot (e.g. role-scoped
		// writable paths), refuse symlinks or targets that resolve outside RepoRoot so a
		// repo-controlled symlink can never widen Landlock RW access onto host paths.
		cleanExtra := filepath.Clean(trimmed)
		if cleanRepoRoot != "" && strings.HasPrefix(cleanExtra, cleanRepoRoot+string(filepath.Separator)) {
			rel, relErr := filepath.Rel(cleanRepoRoot, cleanExtra)
			if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				slog.Warn("refusing repo-internal path outside repo root in Landlock extra_rw_paths", "path", cleanExtra)
				continue
			}
			cur := cleanRepoRoot
			deepestExisting := cleanRepoRoot
			hasSymlink := false
			for _, part := range strings.Split(rel, string(filepath.Separator)) {
				if part == "" || part == "." {
					continue
				}
				cur = filepath.Join(cur, part)
				linfo, lerr := os.Lstat(cur)
				if lerr != nil {
					if os.IsNotExist(lerr) {
						break
					}
					hasSymlink = true
					break
				}
				if linfo.Mode()&os.ModeSymlink != 0 {
					hasSymlink = true
					break
				}
				deepestExisting = cur
			}
			if hasSymlink {
				slog.Warn("refusing repo-internal symlink in Landlock extra_rw_paths", "path", cleanExtra)
				continue
			}
			realDeep, evalErr := filepath.EvalSymlinks(deepestExisting)
			if evalErr != nil {
				slog.Warn("refusing unresolvable repo-internal path in Landlock extra_rw_paths", "path", cleanExtra, "error", evalErr)
				continue
			}
			realDeep = filepath.Clean(realDeep)
			if realDeep != realRepoRoot && !strings.HasPrefix(realDeep, realRepoRoot+string(filepath.Separator)) {
				slog.Warn("refusing repo-internal path resolving outside repo root in Landlock extra_rw_paths", "path", cleanExtra, "resolved", realDeep)
				continue
			}
		}
		if _, statErr := os.Stat(trimmed); statErr != nil && os.IsNotExist(statErr) {
			slog.Warn("execution.sandbox.extra_rw_paths entry does not exist; skipping Landlock RW rule",
				"path", trimmed,
			)
		}
		optionalRWPaths = appendResolved(optionalRWPaths, trimmed)
	}

	roExecPaths := []string{
		"/usr/lib",
		"/usr/lib64",
		"/lib",
		"/lib64",
		"/usr/local/lib",
		"/usr/share",
		"/usr/include",
		"/etc/ld.so.cache",
		"/etc/ld.so.conf",
		"/etc/ld.so.conf.d",
		"/etc/ssl/certs",
		"/etc/ca-certificates",
		"/etc/localtime",
		"/etc/timezone",
		"/etc/nsswitch.conf",
		"/etc/hosts",
		"/etc/resolv.conf",
		"/etc/passwd",
		"/etc/group",
		"/proc/self",
	}
	// Shell commands (run_bash / start_bg) need standard POSIX binaries under /bin and /usr/bin,
	// while intentionally keeping /usr/local/bin (gh, tea, docker, devcontainer in the official
	// container image) excluded. On native hosts where apt/pkg installs gh under /usr/bin/gh,
	// shell_guard, env filtering, and Landlock hiding ~/.config/gh + runtime credential dirs
	// prevent unauthorized use.
	// When python3 resolves to a non-ELF wrapper script (e.g. pyenv/asdf/mise/uv shim),
	// also allow its shebang interpreter, wrapper directory, and standard POSIX bins.
	needPOSIXBins := strings.TrimSpace(req.Command) != "python3"
	if !needPOSIXBins {
		if interp, isScript := inspectShebangScript(targetBin); isScript {
			needPOSIXBins = true
			if interp != "" {
				roExecPaths = appendResolved(roExecPaths, interp)
			}
			roExecPaths = appendResolved(roExecPaths, filepath.Dir(targetBin))
		}
	}
	if needPOSIXBins {
		for _, p := range []string{"/bin", "/usr/bin", "/etc/alternatives"} {
			roExecPaths = appendResolved(roExecPaths, p)
		}
	}
	if pyEtc, globErr := filepath.Glob("/etc/python3*"); globErr == nil {
		for _, p := range pyEtc {
			roExecPaths = appendResolved(roExecPaths, p)
		}
	}
	var roPaths []string
	if req.ReadOnlyRepo {
		if req.DisallowRWExec {
			roPaths = appendResolved(roPaths, req.RepoRoot)
		} else {
			roExecPaths = appendResolved(roExecPaths, req.RepoRoot)
		}
	}
	roExecPaths = appendResolved(roExecPaths, targetBin)
	for _, extra := range req.Config.ExtraROPaths {
		roExecPaths = appendResolved(roExecPaths, extra)
	}

	return landlockExecSpec{
		TargetBinary:    targetBin,
		RWPaths:         dedupeStrings(rwPaths),
		OptionalRWPaths: dedupeStrings(optionalRWPaths),
		ROPaths:         dedupeStrings(roPaths),
		ROExecPaths:     dedupeStrings(roExecPaths),
		DevRWFiles:      []string{"/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"},
		AllowRWExec:     !req.DisallowRWExec && strings.TrimSpace(req.Command) != "python3",
		BlockTCPConnect: req.Config.BlockTCPConnect,
		RequireTCPBlock: req.Config.BlockTCPConnect && mode != SandboxAuto,
	}
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

// MaybeRunLandlockHelper checks whether the current process was spawned as the
// internal Landlock helper (argv[1] == LandlockExecFlag). When true, it applies
// the Linux Landlock ruleset strictly to the current child process and replaces
// itself with python3 via syscall.Exec. It only returns false in normal server mode.
func MaybeRunLandlockHelper() bool {
	if len(os.Args) < 2 || os.Args[1] != LandlockExecFlag {
		return false
	}

	// Pin this goroutine to its OS thread so PR_SET_NO_NEW_PRIVS,
	// landlock_restrict_self, and syscall.Exec are guaranteed to execute
	// on the exact same kernel thread (Landlock is applied per thread).
	runtime.LockOSThread()

	raw := os.Getenv(landlockSpecEnv)
	if raw == "" {
		fmt.Fprintln(os.Stderr, "landlock helper error: missing exec spec")
		os.Exit(126)
	}
	var spec landlockExecSpec
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		fmt.Fprintf(os.Stderr, "landlock helper error: invalid exec spec: %v\n", err)
		os.Exit(126)
	}
	if spec.TargetBinary == "" || len(os.Args) < 4 || os.Args[2] != "--" {
		fmt.Fprintln(os.Stderr, "landlock helper error: empty target binary or missing argv after --")
		os.Exit(126)
	}
	targetArgs := os.Args[3:]

	if err := applyLandlockRuleset(spec); err != nil {
		fmt.Fprintf(os.Stderr, "landlock helper error: %v\n", err)
		os.Exit(126)
	}

	cleanedEnv := stripLandlockSpecEnv(os.Environ())
	if err := syscall.Exec(spec.TargetBinary, targetArgs, cleanedEnv); err != nil {
		fmt.Fprintf(os.Stderr, "landlock helper exec %q failed: %v\n", spec.TargetBinary, err)
		os.Exit(126)
	}
	return true
}

func applyLandlockRuleset(spec landlockExecSpec) error {
	abi := LandlockABIVersion()
	if abi < 1 {
		return errors.New("linux landlock LSM is not supported by kernel")
	}
	if spec.BlockTCPConnect && spec.RequireTCPBlock && abi < 4 {
		return fmt.Errorf("linux landlock ABI=%d does not support TCP connect restriction (requires ABI >= 4)", abi)
	}

	attr, attrSize := buildLandlockRulesetAttr(abi, spec.BlockTCPConnect)
	handled := attr.handledAccessFS
	r1, _, errno := syscall.Syscall(
		sysLandlockCreateRuleset,
		uintptr(unsafe.Pointer(&attr)),
		attrSize,
		0,
	)
	if errno != 0 {
		return fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	rulesetFd := int(r1)
	defer func() {
		if rulesetFd >= 0 {
			_ = syscall.Close(rulesetFd)
		}
	}()

	rwAccess := landlockRWDirAccess
	if spec.AllowRWExec {
		rwAccess |= landlockAccessFSExecute
	}
	for _, p := range spec.RWPaths {
		if err := addLandlockPathRule(rulesetFd, p, rwAccess, handled, true); err != nil {
			return fmt.Errorf("add RW rule for %q: %w", p, err)
		}
	}
	for _, p := range spec.OptionalRWPaths {
		if err := addLandlockPathRule(rulesetFd, p, rwAccess, handled, false); err != nil {
			return fmt.Errorf("add optional RW rule for %q: %w", p, err)
		}
	}
	for _, p := range spec.ROPaths {
		if err := addLandlockPathRule(rulesetFd, p, landlockRODirAccess, handled, false); err != nil {
			return fmt.Errorf("add RO-noexec rule for %q: %w", p, err)
		}
	}
	for _, p := range spec.ROExecPaths {
		if err := addLandlockPathRule(rulesetFd, p, landlockROExecDirAccess, handled, false); err != nil {
			return fmt.Errorf("add RO rule for %q: %w", p, err)
		}
	}
	for _, p := range spec.DevRWFiles {
		if err := addLandlockPathRule(rulesetFd, p, landlockDevRWFileAccess, handled, false); err != nil {
			return fmt.Errorf("add dev rule for %q: %w", p, err)
		}
	}

	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("prctl(PR_SET_NO_NEW_PRIVS): %w", errno)
	}
	if _, _, errno := syscall.Syscall(sysLandlockRestrictSelf, uintptr(rulesetFd), 0, 0); errno != 0 {
		return fmt.Errorf("landlock_restrict_self: %w", errno)
	}

	_ = syscall.Close(rulesetFd)
	rulesetFd = -1
	return nil
}

func addLandlockPathRule(rulesetFd int, path string, desiredAccess, handled uint64, required bool) error {
	fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) && !required {
			return nil
		}
		return err
	}
	defer func() { _ = syscall.Close(fd) }()

	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}

	access := desiredAccess & handled
	if (st.Mode & syscall.S_IFMT) != syscall.S_IFDIR {
		access &= landlockFileCompatibleMask
	}
	if access == 0 {
		return nil
	}

	rule := landlockPathBeneathAttr{
		allowedAccess: access,
		parentFd:      int32(fd),
	}
	_, _, errno := syscall.Syscall6(
		sysLandlockAddRule,
		uintptr(rulesetFd),
		landlockRulePathBeneath,
		uintptr(unsafe.Pointer(&rule)),
		0,
		0,
		0,
	)
	if errno != 0 {
		return errno
	}
	return nil
}

// inspectShebangScript reports whether path starts with a #! shebang line
// (rather than an ELF binary) and returns the parsed interpreter path if any.
func inspectShebangScript(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()

	var buf [256]byte
	n, err := f.Read(buf[:])
	if n < 2 || (err != nil && n == 0) {
		return "", false
	}
	if buf[0] != '#' || buf[1] != '!' {
		return "", false
	}
	line := string(buf[2:n])
	if idx := strings.IndexAny(line, "\r\n"); idx >= 0 {
		line = line[:idx]
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", true
	}
	return fields[0], true
}
