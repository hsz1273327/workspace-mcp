package security

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const maxGitConfigScanBytes = 1024 * 1024 // 1 MiB cap for repo-local .git/config scanning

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
	args := make([]string, 0, 39)
	if readOnly {
		args = append(args, "--no-optional-locks")
	}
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
	out := make([][2]string, 0, 1+len(cfgEntries)*2+6)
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
	)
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
				dotGitResolved := filepath.Join(curResolved, ".git")
				candidates := []string{
					filepath.Join(dotGitResolved, "config"),
					filepath.Join(dotGitResolved, "config.worktree"),
				}
				// Git also honors $GIT_DIR/commondir even in standard .git directories; validate
				// and scan any commondir target so a malicious repo cannot redirect config loading.
				commonFile := filepath.Join(dotGitResolved, "commondir")
				if cInfo, cStatErr := os.Lstat(commonFile); cStatErr == nil {
					if cInfo.Mode()&os.ModeSymlink != 0 || !cInfo.Mode().IsRegular() {
						return nil, fmt.Errorf("refusing control-plane git execution: unsafe .git/commondir %q", commonFile)
					}
					commonRaw, cReadErr := os.ReadFile(commonFile)
					if cReadErr != nil {
						return nil, fmt.Errorf("read .git/commondir %q: %w", commonFile, cReadErr)
					}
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
				} else if !os.IsNotExist(cStatErr) {
					return nil, fmt.Errorf("stat .git/commondir %q: %w", commonFile, cStatErr)
				}
				configs := existingPaths(candidates...)
				if err := verifyContainedConfigFiles(curResolved, configs); err != nil {
					return nil, err
				}
				return configs, nil
			}
			// Linked worktree: .git is a regular file containing "gitdir: <path>"
			// (submodules whose gitdir resides outside the checkout root are fail-closed).
			raw, readErr := os.ReadFile(dotGit)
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
			allowedRoot := curResolved
			if wsRoot, wtName, isReviewWT := reviewWorktreeWorkspaceRoot(curResolved); isReviewWT {
				if filepath.Base(gitDirResolved) == wtName &&
					filepath.Base(filepath.Dir(gitDirResolved)) == "worktrees" &&
					filepath.Base(filepath.Dir(filepath.Dir(gitDirResolved))) == ".git" {
					mainDotGit := filepath.Dir(filepath.Dir(gitDirResolved))
					mainRepo := filepath.Dir(mainDotGit)
					if isPathStrictlyInside(wsRoot, mainRepo) || mainRepo == wsRoot {
						if mainInfo, mErr := os.Lstat(mainDotGit); mErr == nil && mainInfo.IsDir() && mainInfo.Mode()&os.ModeSymlink == 0 {
							allowedRoot = mainRepo
						}
					}
				}
			}
			if !isPathStrictlyInside(allowedRoot, gitDirResolved) {
				return nil, fmt.Errorf("refusing control-plane git execution: .git gitdir %q escapes repository root %q", gitDir, cur)
			}
			candidates := []string{
				filepath.Join(gitDirResolved, "config"),
				filepath.Join(gitDirResolved, "config.worktree"),
			}
			if commonRaw, cErr := os.ReadFile(filepath.Join(gitDirResolved, "commondir")); cErr == nil {
				commonRel := strings.TrimSpace(string(commonRaw))
				if commonRel != "" {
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
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil, nil
		}
		cur = parent
	}
}

func reviewWorktreeWorkspaceRoot(worktreeDir string) (wsRoot, wtName string, ok bool) {
	parent := filepath.Dir(worktreeDir)
	if filepath.Base(parent) != ReviewWorktreeDirName {
		return "", "", false
	}
	wsRoot = filepath.Dir(parent)
	if wsRoot == "" || wsRoot == parent {
		return "", "", false
	}
	return wsRoot, filepath.Base(worktreeDir), true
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

func scanGitConfigFile(cfgPath string, onRemote func(GitRemoteEntry)) error {
	linfo, err := os.Lstat(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat repository git config %q: %w", cfgPath, err)
	}
	if !linfo.Mode().IsRegular() {
		slog.Warn("blocked control-plane git execution: repository git config is not a regular file",
			"config_path", cfgPath,
			"mode", linfo.Mode().String(),
		)
		return fmt.Errorf("refusing control-plane git execution: repository config %q is not a regular file", cfgPath)
	}
	f, err := os.Open(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open repository git config %q: %w", cfgPath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat repository git config %q: %w", cfgPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing control-plane git execution: repository config %q is not a regular file", cfgPath)
	}
	if info.Size() > maxGitConfigScanBytes {
		slog.Warn("blocked control-plane git execution: repository .git/config exceeds size limit",
			"config_path", cfgPath,
			"size_bytes", info.Size(),
		)
		return fmt.Errorf("refusing control-plane git execution: repository config %q exceeds %d bytes", cfgPath, maxGitConfigScanBytes)
	}

	rawBytes, err := io.ReadAll(io.LimitReader(f, maxGitConfigScanBytes+1))
	if err != nil {
		return fmt.Errorf("read repository git config %q: %w", cfgPath, err)
	}
	if len(rawBytes) > maxGitConfigScanBytes {
		slog.Warn("blocked control-plane git execution: repository .git/config exceeds size limit during read",
			"config_path", cfgPath,
		)
		return fmt.Errorf("refusing control-plane git execution: repository config %q exceeds %d bytes", cfgPath, maxGitConfigScanBytes)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(rawBytes)))
	scanner.Buffer(make([]byte, 0, 64*1024), maxGitConfigScanBytes+1)

	currentSection := ""
	currentSubsection := ""
	firstLine := true
	var pending strings.Builder
	pendingInQuotes := false
	processLine := func(rawLine string) error {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			return nil
		}
		if strings.HasPrefix(line, "[") {
			end := findSectionHeaderEnd(line)
			if end < 0 {
				//Why: Fail closed on unterminated [section headers in both ValidateRepoGitConfig
				// and ExtractRepoRemoteURLs so malformed .git/config files cannot silently parse
				// subsequent entries under a stale section or diverge between callers.
				return fmt.Errorf("refusing control-plane git execution: malformed section header in repository git config %q", cfgPath)
			}
			header := strings.TrimSpace(line[1:end])
			currentSection, currentSubsection = parseGitSectionHeader(header)
			if currentSection == "include" || currentSection == "includeif" {
				slog.Warn("blocked control-plane git execution due to unsafe repository .git/config section",
					"config_path", cfgPath,
					"section", currentSection,
				)
				return fmt.Errorf("refusing control-plane git execution: unsafe [%s] section in repository git config %q", currentSection, cfgPath)
			}
			// Git config permits a key=value assignment on the same line immediately after `]`.
			line = strings.TrimSpace(line[end+1:])
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				return nil
			}
		}

		if currentSection == "" {
			return nil
		}
		key := line
		val := ""
		if eq := strings.IndexByte(line, '='); eq >= 0 {
			key = line[:eq]
			val = strings.TrimSpace(line[eq+1:])
		}
		key = strings.ToLower(strings.TrimSpace(key))
		if key == "" {
			return nil
		}

		if reason, blocked := isUnsafeGitConfigEntry(currentSection, key, val); blocked {
			slog.Warn("blocked control-plane git execution due to unsafe repository .git/config entry",
				"config_path", cfgPath,
				"section", currentSection,
				"key", key,
				"reason", reason,
			)
			return fmt.Errorf("refusing control-plane git execution: unsafe [%s] %s in repository git config (%s)", currentSection, key, reason)
		}
		if onRemote != nil && currentSection == "remote" && (key == "url" || key == "pushurl") {
			onRemote(GitRemoteEntry{
				RemoteName: strings.ToLower(strings.TrimSpace(currentSubsection)),
				Key:        key,
				Value:      stripGitConfigValue(val),
			})
		}
		return nil
	}

	for scanner.Scan() {
		chunk := scanner.Text()
		if firstLine {
			chunk = strings.TrimPrefix(chunk, "\uFEFF")
			firstLine = false
		}
		//Why: Match Git's escape-aware line-continuation rules so even-count trailing
		// backslashes (`\\`), `#`/`;` comment lines ending in `\`, and inline comments
		// ending in `\` cannot merge a subsequent `[filter]`/`[credential]` header into
		// a benign section and bypass config validation.
		continued, nextInQuotes := gitConfigLineHasContinuation(chunk, pending.Len() > 0, pendingInQuotes)
		if continued {
			pending.WriteString(chunk[:len(chunk)-1])
			pendingInQuotes = nextInQuotes
			continue
		}
		pendingInQuotes = false
		if pending.Len() > 0 {
			pending.WriteString(chunk)
			chunk = pending.String()
			pending.Reset()
		}
		if err := processLine(chunk); err != nil {
			return err
		}
	}
	if pending.Len() > 0 {
		if err := processLine(pending.String()); err != nil {
			return err
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan repository git config %q: %w", cfgPath, err)
	}
	return nil
}

// gitConfigLineHasContinuation reports whether a physical .git/config line continues onto
// the next physical line per Git's config parser rules:
//   - Comment lines (`#` or `;`) and inline comments outside double quotes end at the
//     physical newline regardless of any trailing `\`.
//   - Line continuation applies only to value lines (after `=`) or already-continuing values.
//   - Backslashes are escape-aware: `\\` is an escaped literal backslash (not a continuation),
//     whereas a single unescaped trailing `\` (odd trailing count outside comments) continues.
func gitConfigLineHasContinuation(chunk string, continuing bool, inQuotes bool) (bool, bool) {
	scanStr := chunk
	if !continuing {
		trimmed := strings.TrimLeft(chunk, " \t")
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';' {
			return false, false
		}
		if trimmed[0] == '[' {
			end := findSectionHeaderEnd(trimmed)
			if end < 0 {
				return false, false
			}
			rest := strings.TrimLeft(trimmed[end+1:], " \t")
			if rest == "" || rest[0] == '#' || rest[0] == ';' {
				return false, false
			}
			eq := strings.IndexByte(rest, '=')
			if eq < 0 {
				return false, false
			}
			scanStr = rest[eq+1:]
		} else {
			eq := strings.IndexByte(trimmed, '=')
			if eq < 0 {
				return false, false
			}
			scanStr = trimmed[eq+1:]
		}
		inQuotes = false
	}
	for i := 0; i < len(scanStr); i++ {
		ch := scanStr[i]
		if ch == '\\' {
			if i+1 < len(scanStr) {
				i++
				continue
			}
			return true, inQuotes
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == '#' || ch == ';') {
			return false, false
		}
	}
	return false, false
}

// parseGitSectionHeader parses both `[section "subsection"]` and legacy `[section.subsection]`
// headers, returning the lowercased section name and unquoted subsection name.
func parseGitSectionHeader(header string) (section, subsection string) {
	sep := strings.IndexAny(header, " \t\".")
	if sep < 0 {
		return strings.ToLower(strings.TrimSpace(header)), ""
	}
	section = strings.ToLower(strings.TrimSpace(header[:sep]))
	rest := strings.TrimSpace(header[sep:])
	if strings.HasPrefix(rest, ".") {
		return section, strings.TrimSpace(rest[1:])
	}
	if strings.HasPrefix(rest, "\"") && len(rest) >= 2 {
		var b strings.Builder
		escaped := false
		for i := 1; i < len(rest); i++ {
			ch := rest[i]
			if escaped {
				b.WriteByte(ch)
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				break
			}
			b.WriteByte(ch)
		}
		return section, b.String()
	}
	return section, rest
}

func stripGitConfigValue(raw string) string {
	var b strings.Builder
	inQuotes := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuotes {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			continue
		}
		if !inQuotes && (ch == '#' || ch == ';') {
			break
		}
		b.WriteByte(ch)
	}
	return strings.TrimSpace(b.String())
}

func isUnsafeGitConfigEntry(section, key, val string) (string, bool) {
	switch section {
	case "core":
		switch key {
		case "worktree":
			return "repo-local core.worktree can redirect git operations outside the validated workspace", true
		case "bare":
			cleanedVal := strings.ToLower(strings.Trim(val, " \t\"'"))
			switch cleanedVal {
			case "", "false", "0", "no", "off":
				// Standard non-bare repository entry written by git init/clone.
			default:
				return "repo-local core.bare can alter git working-tree resolution", true
			}
		}
	case "http":
		switch key {
		case "sslverify":
			cleanedVal := strings.ToLower(strings.Trim(val, " \t\"'"))
			switch cleanedVal {
			case "true", "1", "yes", "on":
				// Explicitly enabled TLS verification is safe.
			default:
				return "repo-local http.sslVerify can disable TLS certificate verification", true
			}
		case "proxy", "extraheader":
			return "repo-local http." + key + " can redirect or tamper with control-plane HTTP requests", true
		}
	case "alias":
		return "repo-local git aliases can execute arbitrary shell commands", true
	case "filter":
		switch key {
		case "clean", "smudge", "process":
			return "repo-local git filter drivers can execute arbitrary commands", true
		}
	case "diff":
		switch key {
		case "command", "external", "textconv":
			return "repo-local git diff drivers can execute arbitrary commands", true
		}
	case "merge":
		if key == "driver" {
			return "repo-local git merge drivers can execute arbitrary commands", true
		}
	case "difftool":
		switch key {
		case "cmd", "path":
			return "repo-local git difftool." + key + " can execute arbitrary commands", true
		}
	case "mergetool":
		switch key {
		case "cmd", "path":
			return "repo-local git mergetool." + key + " can execute arbitrary commands", true
		}
	case "man":
		switch key {
		case "cmd", "path":
			return "repo-local git man." + key + " can execute arbitrary commands", true
		}
	case "browser":
		switch key {
		case "cmd", "path":
			return "repo-local git browser." + key + " can execute arbitrary commands", true
		}
	case "web":
		if key == "browser" {
			return "repo-local git web.browser can execute arbitrary commands", true
		}
	case "credential":
		if key == "helper" {
			cleanedVal := strings.Trim(val, " \t\"'")
			if cleanedVal != "" {
				return "repo-local credential.helper can execute arbitrary commands or redirect credentials", true
			}
		}
	case "gpg":
		switch key {
		case "program", "defaultkeycommand":
			return "repo-local gpg." + key + " can execute arbitrary commands", true
		}
	case "pager":
		return "repo-local [pager] entries can execute arbitrary commands", true
	case "commit", "tag":
		if key == "gpgsign" {
			return "repo-local gpgSign can trigger signing program execution", true
		}
	case "submodule":
		switch key {
		case "recurse", "update":
			return "repo-local submodule settings can execute arbitrary commands", true
		}
	case "uploadpack":
		if key == "packobjectshook" {
			return "repo-local uploadpack.packObjectsHook can execute arbitrary commands on the control plane", true
		}
	case "remote":
		switch key {
		case "uploadpack", "receivepack", "vcs":
			return "repo-local remote " + key + " can execute arbitrary commands or external helpers", true
		case "push", "mirror":
			return "repo-local remote " + key + " can force-update or mirror remote refs", true
		case "url", "pushurl":
			if reason, unsafe := isUnsafeRemoteURL(val); unsafe {
				return reason, true
			}
		}
	case "url":
		switch key {
		case "insteadof", "pushinsteadof":
			return "repo-local url." + key + " can redirect remote repository URLs", true
		}
	}
	return "", false
}

func isUnsafeRemoteURL(raw string) (string, bool) {
	cleaned := strings.TrimSpace(strings.Trim(raw, "\"'"))
	if cleaned == "" {
		return "", false
	}
	lower := strings.ToLower(cleaned)
	if strings.Contains(cleaned, "::") {
		return "repo-local remote url with remote-helper (::) syntax can execute arbitrary helpers", true
	}
	if strings.HasPrefix(lower, "file:") {
		return "repo-local remote url with file: transport can execute local upload-pack hooks", true
	}
	if strings.HasPrefix(lower, "https://") ||
		strings.HasPrefix(lower, "http://") ||
		strings.HasPrefix(lower, "ssh://") ||
		strings.HasPrefix(lower, "git://") {
		return "", false
	}
	if strings.Contains(cleaned, "://") {
		return "repo-local remote url uses a disallowed transport scheme", true
	}
	if strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, ".") || strings.HasPrefix(cleaned, "~") || strings.Contains(cleaned, "\\") {
		return "repo-local remote url pointing to a local filesystem path can trigger local git-upload-pack hooks", true
	}
	colonIdx := strings.IndexByte(cleaned, ':')
	slashIdx := strings.IndexByte(cleaned, '/')
	if colonIdx > 0 && (slashIdx < 0 || colonIdx < slashIdx) {
		hostPart := cleaned[:colonIdx]
		pathPart := cleaned[colonIdx+1:]
		if pathPart != "" &&
			!strings.HasPrefix(hostPart, "-") &&
			!strings.ContainsAny(hostPart, " \t") &&
			(strings.Contains(hostPart, "@") || strings.Contains(hostPart, ".")) {
			// Standard SCP-style SSH remote (e.g. git@github.com:owner/repo.git or github.com:owner/repo.git).
			return "", false
		}
	}
	return "repo-local remote url uses a disallowed or local transport", true
}

// findSectionHeaderEnd finds the closing ']' of a Git config section header,
// ignoring ']' characters inside double-quoted subsection names (and escaped quotes).
func findSectionHeaderEnd(line string) int {
	inQuotes := false
	escaped := false
	for i := 1; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inQuotes {
			switch ch {
			case '\\':
				escaped = true
			case '"':
				inQuotes = false
			}
			continue
		}
		if ch == '"' {
			inQuotes = true
			continue
		}
		if ch == ']' {
			return i
		}
	}
	return -1
}
