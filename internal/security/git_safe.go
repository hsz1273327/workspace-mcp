package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	maxGitConfigScanBytes  = 1024 * 1024 // 1 MiB cap for repo-local .git/config scanning
	maxGitPointerFileBytes = 64 * 1024   // 64 KiB cap for .git pointer and commondir files
)

// SafeGitArgs returns hardened global git CLI flags that MUST be prepended to every
// control-plane git invocation. They override dangerous repository-local .git/config
// and .git/hooks execution vectors (core.hooksPath, core.fsmonitor, core.pager,
// core.sshCommand, core.editor, sequence.editor, core.askPass, core.gitProxy,
// core.alternateRefsCommand, protocol.ext.allow, gpg.program, commit.gpgSign,
// tag.gpgSign, submodule.recurse) so a malicious repository or compromised
// DevContainer cannot trigger arbitrary command execution on the control plane.
//
// When readOnly is true, --no-optional-locks is included to avoid acquiring optional
// index locks during read-only inspection (e.g. git status, git diff, git show).
func SafeGitArgs(readOnly bool) []string {
	args := make([]string, 0, 40)
	if readOnly {
		args = append(args, "--no-optional-locks")
	}
	//Why: Disable refs/replace/* object substitution at the shared control-plane git boundary
	// so untrusted repo writers cannot alias commits/trees to bypass policy checks or execution.
	args = append(args, "--no-replace-objects")
	args = append(args,
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.sshCommand=ssh",
		"-c", "core.editor=false",
		"-c", "sequence.editor=false",
		"-c", "core.askPass=",
		"-c", "core.gitProxy=",
		"-c", "core.alternateRefsCommand=",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "uploadpack.packObjectsHook=",
		"-c", "credential.helper=",
		"-c", "diff.external=false",
		"-c", "diff.relative=false",
		"-c", "gpg.program=false",
		"-c", "gpg.ssh.defaultKeyCommand=false",
		"-c", "commit.gpgSign=false",
		"-c", "tag.gpgSign=false",
		"-c", "submodule.recurse=false",
	)
	return args
}

// SafeGitEnvPairs returns environment variable key/value pairs using Git 2.31+
// GIT_CONFIG_COUNT / GIT_CONFIG_KEY_N / GIT_CONFIG_VALUE_N plus non-interactive
// pager/editor/prompt variables so child git processes spawned by control-plane
// CLIs (such as gh or tea) inherit hardened repository-config overrides.
func SafeGitEnvPairs() [][2]string {
	cfgEntries := [][2]string{
		{"core.hooksPath", os.DevNull},
		{"core.fsmonitor", "false"},
		{"core.pager", "cat"},
		{"core.sshCommand", "ssh"},
		{"core.editor", "false"},
		{"sequence.editor", "false"},
		{"core.askPass", ""},
		{"core.gitProxy", ""},
		{"core.alternateRefsCommand", ""},
		{"protocol.ext.allow", "never"},
		{"protocol.file.allow", "never"},
		{"uploadpack.packObjectsHook", ""},
		{"credential.helper", ""},
		{"diff.external", "false"},
		{"diff.relative", "false"},
		{"gpg.program", "false"},
		{"gpg.ssh.defaultKeyCommand", "false"},
		{"commit.gpgSign", "false"},
		{"tag.gpgSign", "false"},
		{"submodule.recurse", "false"},
	}
	out := make([][2]string, 0, 1+len(cfgEntries)*2+7)
	out = append(out, [2]string{"GIT_CONFIG_COUNT", strconv.Itoa(len(cfgEntries))})
	for i, kv := range cfgEntries {
		idx := strconv.Itoa(i)
		out = append(out,
			[2]string{"GIT_CONFIG_KEY_" + idx, kv[0]},
			[2]string{"GIT_CONFIG_VALUE_" + idx, kv[1]},
		)
	}
	out = append(out,
		[2]string{"GIT_PAGER", "cat"},
		[2]string{"PAGER", "cat"},
		[2]string{"GIT_EDITOR", "false"},
		[2]string{"GIT_SEQUENCE_EDITOR", "false"},
		[2]string{"EDITOR", "false"},
		[2]string{"GIT_TERMINAL_PROMPT", "0"},
		[2]string{"GIT_NO_REPLACE_OBJECTS", "1"},
	)
	return out
}

var ambientGitRepoEnvKeys = map[string]struct{}{
	"GIT_DIR":                          {},
	"GIT_WORK_TREE":                    {},
	"GIT_INDEX_FILE":                   {},
	"GIT_COMMON_DIR":                   {},
	"GIT_OBJECT_DIRECTORY":             {},
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": {},
	"GIT_NAMESPACE":                    {},
	"GIT_SUPER_PREFIX":                 {},
	"GIT_CEILING_DIRECTORIES":          {},
	"GIT_DISCOVERY_ACROSS_FILESYSTEM":  {},
	"GIT_CONFIG_PARAMETERS":            {},
	"GIT_CONFIG_COUNT":                 {},
	"GIT_REPLACE_REF_BASE":             {},
	"GIT_NO_REPLACE_OBJECTS":           {},
}

// StripAmbientGitRepoEnv removes ambient Git repository-selection and config-injection
// environment variables so host env cannot redirect control-plane git/gh/tea subprocesses
// away from the validated cmd.Dir and PathGuard-confined repository.
func StripAmbientGitRepoEnv(env []string) []string {
	//Why: SafeGitEnvPairs overrides git config keys but does not unset GIT_DIR/GIT_WORK_TREE
	// or related repo-selection env vars, which otherwise override cmd.Dir repo discovery.
	out := make([]string, 0, len(env))
	for _, kv := range env {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(kv[:eq])
		if _, drop := ambientGitRepoEnvKeys[key]; drop {
			continue
		}
		if strings.HasPrefix(key, "GIT_CONFIG_KEY_") || strings.HasPrefix(key, "GIT_CONFIG_VALUE_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// findGitSubcommandIndex returns the index of the first non-flag token before "--",
// which corresponds to the git subcommand even when safe global flags (such as
// --no-pager or -P) precede it. Returns -1 if no subcommand is present.
func findGitSubcommandIndex(args []string) int {
	for i, arg := range args {
		trimmed := strings.TrimSpace(arg)
		if trimmed == "--" {
			return -1
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "-") {
			continue
		}
		return i
	}
	return -1
}

// InjectNoExtDiff inserts --no-ext-diff and --no-textconv immediately after diff-capable
// git subcommands (diff, show, log, diff-tree, diff-index, diff-files) — even when preceded
// by global flags such as --no-pager or -P — so poisoned repo-local diff.external or
// diff.<driver>.textconv settings cannot execute arbitrary binaries on the control plane.
func InjectNoExtDiff(subcommandArgs []string) []string {
	idx := findGitSubcommandIndex(subcommandArgs)
	if idx < 0 {
		return subcommandArgs
	}
	switch strings.ToLower(strings.TrimSpace(subcommandArgs[idx])) {
	case "diff", "show", "log", "diff-tree", "diff-index", "diff-files":
		out := make([]string, 0, len(subcommandArgs)+2)
		out = append(out, subcommandArgs[:idx+1]...)
		out = append(out, "--no-ext-diff", "--no-textconv")
		out = append(out, subcommandArgs[idx+1:]...)
		return out
	default:
		return subcommandArgs
	}
}

// IsReadOnlyGitSubcommand reports whether the git subcommand (skipping any leading
// global flags such as --no-pager or -P) is purely read-only and safe to run with
// --no-optional-locks.
func IsReadOnlyGitSubcommand(args []string) bool {
	idx := findGitSubcommandIndex(args)
	if idx < 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(args[idx])) {
	case "status", "diff", "log", "show", "rev-parse", "ls-files", "diff-tree", "diff-index", "diff-files":
		return true
	default:
		return false
	}
}

// ValidateRepoGitConfig performs a lightweight fail-closed static scan of the repository's
// local .git/config (and worktree config / commondir config if workDir is inside a linked
// worktree or submodule) before running control-plane git. It blocks executable local
// config vectors that cannot be exhaustively overridden via static -c flags, including
// [alias], [include]/[includeIf], [filter *] clean/smudge/process, [diff *] external/command/textconv,
// [merge *] driver, and shell [credential] helpers (!...).
// GitRemoteEntry represents a remote url/pushurl entry discovered in repository git config.
type GitRemoteEntry struct {
	RemoteName string // lowercase remote name (e.g. "origin")
	Key        string // "url" or "pushurl"
	Value      string // cleaned remote URL value
}

func ValidateRepoGitConfig(workDir string) error {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return nil
	}
	cfgPaths, err := discoverRepoGitConfigPaths(trimmed)
	if err != nil {
		return err
	}
	for _, cfgPath := range cfgPaths {
		if err := scanGitConfigFile(cfgPath, nil); err != nil {
			return err
		}
	}
	return nil
}

// ExtractRepoRemoteURLs discovers the exact same repository git config set validated by
// ValidateRepoGitConfig (nearest gitdir, commondir, and config.worktree for workDir) and
// extracts all [remote ...] url/pushurl entries using the shared fail-closed scanner.
// Why: Sharing the config discovery and parser with ValidateRepoGitConfig guarantees that
// credential host scoping cannot diverge on nested repos, worktrees, BOMs, line
// continuations, inline assignments, legacy [remote.name] headers, or oversized configs.
func ExtractRepoRemoteURLs(workDir string) ([]GitRemoteEntry, error) {
	trimmed := strings.TrimSpace(workDir)
	if trimmed == "" {
		return nil, nil
	}
	cfgPaths, err := discoverRepoGitConfigPaths(trimmed)
	if err != nil {
		return nil, err
	}
	var entries []GitRemoteEntry
	for _, cfgPath := range cfgPaths {
		if err := scanGitConfigFile(cfgPath, func(entry GitRemoteEntry) {
			entries = append(entries, entry)
		}); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

func discoverRepoGitConfigPaths(startDir string) ([]string, error) {
	cur := filepath.Clean(startDir)
	for {
		dotGit := filepath.Join(cur, ".git")
		info, err := os.Lstat(dotGit)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing control-plane git execution: symlinked .git %q is forbidden", dotGit)
			}
			curResolved, rErr := filepath.EvalSymlinks(cur)
			if rErr != nil {
				return nil, fmt.Errorf("resolve repository root %q: %w", cur, rErr)
			}
			if info.IsDir() {
				return discoverDirGitConfigs(cur, curResolved)
			}
			if !info.Mode().IsRegular() {
				return nil, fmt.Errorf("refusing control-plane git execution: unsafe .git entry %q is not a regular file", dotGit)
			}
			return discoverPointerGitConfigs(cur, curResolved, dotGit)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil, nil
		}
		cur = parent
	}
}

func discoverDirGitConfigs(cur, curResolved string) ([]string, error) {
	dotGitResolved := filepath.Join(curResolved, ".git")
	candidates := []string{
		filepath.Join(dotGitResolved, "config"),
		filepath.Join(dotGitResolved, "config.worktree"),
	}
	// Git also honors $GIT_DIR/commondir even in standard .git directories; validate
	// and scan any commondir target so a malicious repo cannot redirect config loading.
	commonFile := filepath.Join(dotGitResolved, "commondir")
	//Why: Read .git/commondir through ReadRegularFileBounded (O_NOFOLLOW|O_NONBLOCK +
	// RegularOnly + size cap) so a repo-writable FIFO, symlink swap, or huge file cannot
	// hang or OOM the control plane.
	commonRaw, cReadErr := ReadRegularFileBounded(commonFile, maxGitPointerFileBytes)
	if cReadErr != nil && !errors.Is(cReadErr, os.ErrNotExist) {
		return nil, fmt.Errorf("refusing control-plane git execution: unsafe .git/commondir %q: %w", commonFile, cReadErr)
	}
	if cReadErr == nil {
		if commonRel := strings.TrimSpace(string(commonRaw)); commonRel != "" {
			commonDir := commonRel
			if !filepath.IsAbs(commonDir) {
				commonDir = filepath.Clean(filepath.Join(dotGitResolved, commonDir))
			}
			commonResolved, crErr := filepath.EvalSymlinks(commonDir)
			if crErr != nil {
				return nil, fmt.Errorf("resolve .git/commondir %q: %w", commonDir, crErr)
			}
			if !isPathStrictlyInside(curResolved, commonResolved) {
				return nil, fmt.Errorf("refusing control-plane git execution: .git/commondir %q escapes repository root %q", commonDir, cur)
			}
			candidates = append(candidates,
				filepath.Join(commonResolved, "config"),
				filepath.Join(commonResolved, "config.worktree"),
			)
		}
	}
	configs := existingPaths(candidates...)
	if err := verifyContainedConfigFiles(curResolved, configs); err != nil {
		return nil, err
	}
	return configs, nil
}

// discoverPointerGitConfigs handles linked worktrees where .git is a regular file containing
// "gitdir: <path>" (submodules whose gitdir resides outside the checkout root are fail-closed).
func discoverPointerGitConfigs(cur, curResolved, dotGit string) ([]string, error) {
	//Why: Use ReadRegularFileBounded on .git pointer files so a FIFO, symlink race,
	// or oversized file planted in an untrusted repository cannot hang or OOM the control plane.
	dotGitResolved := filepath.Join(curResolved, ".git")
	raw, readErr := ReadRegularFileBounded(dotGitResolved, maxGitPointerFileBytes)
	if readErr != nil {
		return nil, fmt.Errorf("read .git pointer %q: %w", dotGit, readErr)
	}
	line := strings.TrimSpace(string(raw))
	gitDirRel, ok := strings.CutPrefix(line, "gitdir:")
	if !ok {
		return nil, fmt.Errorf("malformed .git pointer file %q", dotGit)
	}
	gitDir := strings.TrimSpace(gitDirRel)
	if gitDir == "" {
		return nil, fmt.Errorf("empty gitdir in .git pointer file %q", dotGit)
	}
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Clean(filepath.Join(curResolved, gitDir))
	}
	gitDirResolved, gErr := filepath.EvalSymlinks(gitDir)
	if gErr != nil {
		return nil, fmt.Errorf("resolve .git gitdir %q: %w", gitDir, gErr)
	}
	// Enforce containment: gitdir must reside inside the repository root, OR
	// curResolved must be an isolated review worktree under <wsRoot>/.workspace-mcp-review/<name>
	// whose gitdir points to a real <repo>/.git/worktrees/<name> inside the same <wsRoot>.
	allowedRoot := resolveReviewWorktreeAllowedRoot(curResolved, gitDirResolved)
	if !isPathStrictlyInside(allowedRoot, gitDirResolved) {
		return nil, fmt.Errorf("refusing control-plane git execution: .git gitdir %q escapes repository root %q", gitDir, cur)
	}
	candidates := []string{
		filepath.Join(gitDirResolved, "config"),
		filepath.Join(gitDirResolved, "config.worktree"),
	}
	wtCommonFile := filepath.Join(gitDirResolved, "commondir")
	commonRaw, cErr := ReadRegularFileBounded(wtCommonFile, maxGitPointerFileBytes)
	if cErr != nil && !errors.Is(cErr, os.ErrNotExist) {
		return nil, fmt.Errorf("refusing control-plane git execution: unsafe .git commondir %q: %w", wtCommonFile, cErr)
	}
	if cErr == nil {
		if commonRel := strings.TrimSpace(string(commonRaw)); commonRel != "" {
			commonDir := commonRel
			if !filepath.IsAbs(commonDir) {
				commonDir = filepath.Clean(filepath.Join(gitDirResolved, commonDir))
			}
			commonResolved, crErr := filepath.EvalSymlinks(commonDir)
			if crErr != nil {
				return nil, fmt.Errorf("resolve .git commondir %q: %w", commonDir, crErr)
			}
			if !isPathStrictlyInside(allowedRoot, commonResolved) {
				return nil, fmt.Errorf("refusing control-plane git execution: .git commondir %q escapes repository root %q", commonDir, cur)
			}
			candidates = append(candidates, filepath.Join(commonResolved, "config"))
		}
	}
	configs := existingPaths(candidates...)
	if err := verifyContainedConfigFiles(allowedRoot, configs); err != nil {
		return nil, err
	}
	return configs, nil
}

func resolveReviewWorktreeAllowedRoot(curResolved, gitDirResolved string) string {
	wsRoot, wtName, isReviewWT := reviewWorktreeWorkspaceRoot(curResolved)
	if !isReviewWT {
		return curResolved
	}
	if filepath.Base(gitDirResolved) != wtName ||
		filepath.Base(filepath.Dir(gitDirResolved)) != "worktrees" ||
		filepath.Base(filepath.Dir(filepath.Dir(gitDirResolved))) != ".git" {
		return curResolved
	}
	mainDotGit := filepath.Dir(filepath.Dir(gitDirResolved))
	mainRepo := filepath.Dir(mainDotGit)
	if !isPathStrictlyInside(wsRoot, mainRepo) && mainRepo != wsRoot {
		return curResolved
	}
	if mainInfo, mErr := os.Lstat(mainDotGit); mErr == nil && mainInfo.IsDir() && mainInfo.Mode()&os.ModeSymlink == 0 {
		return mainRepo
	}
	return curResolved
}

func reviewWorktreeWorkspaceRoot(worktreeDir string) (wsRoot, wtName string, ok bool) {
	parent := filepath.Dir(worktreeDir)
	if filepath.Base(parent) == ReviewWorktreeDirName {
		wsRoot = filepath.Dir(parent)
		if wsRoot == "" || wsRoot == parent {
			return "", "", false
		}
		return wsRoot, filepath.Base(worktreeDir), true
	}
	grandparent := filepath.Dir(parent)
	if filepath.Base(grandparent) == ReviewWorktreeDirName && strings.HasPrefix(filepath.Base(parent), "ws_") {
		wsRoot = filepath.Dir(grandparent)
		if wsRoot == "" || wsRoot == grandparent {
			return "", "", false
		}
		return wsRoot, filepath.Base(worktreeDir), true
	}
	return "", "", false
}

func isPathStrictlyInside(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != "." && rel != "" && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func verifyContainedConfigFiles(allowedRoot string, paths []string) error {
	for _, p := range paths {
		resolved, err := filepath.EvalSymlinks(p)
		if err != nil {
			return fmt.Errorf("resolve git config %q: %w", p, err)
		}
		if !isPathStrictlyInside(allowedRoot, resolved) {
			return fmt.Errorf("refusing control-plane git execution: git config %q escapes repository root %q", p, allowedRoot)
		}
	}
	return nil
}

func existingPaths(paths ...string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			continue
		}
		if info, err := os.Stat(clean); err == nil && !info.IsDir() {
			seen[clean] = struct{}{}
			out = append(out, clean)
		}
	}
	return out
}
