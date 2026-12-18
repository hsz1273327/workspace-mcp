package task

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ControlCLIPolicyMode selects whether run_control_cli git global flags default to allowlist or denylist.
type ControlCLIPolicyMode string

const (
	// ControlCLIPolicyAllowlist (default) only permits explicitly allowlisted safe global git flags
	// before the subcommand while still enforcing all mandatory and user-configured denylists.
	ControlCLIPolicyAllowlist ControlCLIPolicyMode = "allowlist"
	// ControlCLIPolicyDenylist permits non-denied global git flags while still strictly enforcing
	// all built-in mandatory denylists plus user-configured extra denylists.
	ControlCLIPolicyDenylist ControlCLIPolicyMode = "denylist"
)

// ControlCLIPolicy configures user-customizable allowlist/denylist rules for RunControlCLI.
// Built-in mandatory denylist entries are non-removable and always take precedence over
// user allowlists or policy mode settings.
// DefaultAllowedGitSubcommands is the default set of standard safe git subcommands
// permitted in allowlist mode, blocking arbitrary repo-local .git/config aliases.
var DefaultAllowedGitSubcommands = []string{
	"status", "diff", "log", "show", "fetch", "pull", "push",
	"branch", "checkout", "switch", "add", "commit", "tag",
	"merge", "rebase", "rev-parse", "rev-list", "remote",
	"ls-remote", "ls-files", "stash", "reset", "restore",
	"cherry-pick", "describe", "shortlog",
	"blame", "grep", "rm", "mv", "clean", "revert",
	"diff-tree", "diff-index", "diff-files", "merge-base",
}

// DefaultAllowedGHSubcommands is the default set of safe GitHub CLI subcommands
// permitted in allowlist mode, blocking host-mutating or credential/local-file
// subcommands (such as secret, variable, gist, ssh-key, gpg-key, extension) by default.
// Why: `gh` executes unsandboxed on the control plane with forge credentials; using an
// explicit subcommand allowlist (matching git) prevents newly added or obscure gh
// subcommands from exposing unexpected host filesystem or credential access.
var DefaultAllowedGHSubcommands = []string{
	"pr", "issue", "release", "run", "workflow",
	"repo", "api", "label", "project", "status", "search", "auth",
}

// DefaultAllowedTeaSubcommands is the default set of safe Gitea CLI subcommands
// permitted in allowlist mode.
var DefaultAllowedTeaSubcommands = []string{
	"issues", "issue", "pulls", "pull", "pr",
	"releases", "release", "repos", "repo",
	"milestones", "milestone", "labels", "label",
	"branches", "branch", "comment", "notifications",
	"orgs", "org", "times", "whoami",
}

type ControlCLIPolicy struct {
	PolicyMode                ControlCLIPolicyMode
	AllowedCLIs               []string
	AllowedGitGlobalFlags     []string
	AllowedGitSubcommands     []string
	AllowedGHSubcommands      []string
	AllowedTeaSubcommands     []string
	ExtraDeniedGitFlags       []string
	ExtraDeniedGitSubcommands []string
	GitCommitPolicy           GitCommitPolicy
	ForgeWorkflow             ForgeWorkflowPolicy
}

// DefaultControlCLIPolicy returns the secure default allowlist policy.
func DefaultControlCLIPolicy() ControlCLIPolicy {
	return ControlCLIPolicy{
		PolicyMode:            ControlCLIPolicyAllowlist,
		AllowedCLIs:           []string{"gh", "tea", "git"},
		AllowedGitGlobalFlags: []string{"--no-pager", "-P", "--version", "-v", "--help", "-h"},
		AllowedGitSubcommands: append([]string(nil), DefaultAllowedGitSubcommands...),
		AllowedGHSubcommands:  append([]string(nil), DefaultAllowedGHSubcommands...),
		AllowedTeaSubcommands: append([]string(nil), DefaultAllowedTeaSubcommands...),
	}
}

type compiledControlCLIPolicy struct {
	mode                  ControlCLIPolicyMode
	allowedCLIs           map[string]struct{}
	allowedGitGlobalFlags map[string]struct{}
	allowedGitSubcommands map[string]struct{}
	allowedGHSubcommands  map[string]struct{}
	allowedTeaSubcommands map[string]struct{}
	extraDeniedGitFlags   []string
	deniedGitSubcommands  map[string]struct{}
	gitCommitPolicy       GitCommitPolicy
	forgeWorkflow         ForgeWorkflowPolicy
}

// Immutable built-in denylist entries that can never be removed by user configuration.
var (
	mandatoryDeniedGitLongFlags = []string{
		"--git-dir", "--work-tree", "--config-env", "--exec-path", "--ext-diff",
		"--upload-pack", "--receive-pack", "--exec",
		"--open-files-in-pager", "--no-index", "--output",
		"--template", "--separate-git-dir",
		"--namespace", "--super-prefix", "--attr-source", "--list-cmds",
	}
	mandatoryDeniedGitShortFlags = []string{"-C", "-c"}
	mandatoryDeniedGitSubcmds    = []string{"config", "difftool", "mergetool"}
	mandatoryDeniedGHSubcmds     = map[string]string{
		"extension": "gh extension can install or execute arbitrary host binaries",
		"ext":       "gh ext can install or execute arbitrary host binaries",
		"alias":     "gh alias can define or execute arbitrary shell commands",
		"config":    "gh config can mutate host gh settings such as editor or pager",
		"codespace": "gh codespace can open remote execution sessions",
		"cs":        "gh cs can open remote execution sessions",
	}
	mandatoryDeniedTeaSubcmds = map[string]string{
		"login":           "tea login can inspect or mutate host Gitea credentials",
		"logins":          "tea logins can inspect or mutate host Gitea credentials",
		"open":            "tea open attempts to launch an external host browser",
		"shellcompletion": "tea shellcompletion is unnecessary on the control plane",
	}
)

func compileControlCLIPolicy(p ControlCLIPolicy) *compiledControlCLIPolicy {
	def := DefaultControlCLIPolicy()

	mode := p.PolicyMode
	if mode != ControlCLIPolicyAllowlist && mode != ControlCLIPolicyDenylist {
		mode = def.PolicyMode
	}

	rawCLIs := p.AllowedCLIs
	if len(rawCLIs) == 0 {
		rawCLIs = def.AllowedCLIs
	}
	allowedCLIs := make(map[string]struct{}, len(rawCLIs))
	for _, c := range rawCLIs {
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			allowedCLIs[trimmed] = struct{}{}
		}
	}

	rawFlags := p.AllowedGitGlobalFlags
	if len(rawFlags) == 0 {
		rawFlags = def.AllowedGitGlobalFlags
	}
	allowedFlags := make(map[string]struct{}, len(rawFlags))
	for _, f := range rawFlags {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			allowedFlags[trimmed] = struct{}{}
		}
	}

	extraDeniedFlags := make([]string, 0, len(p.ExtraDeniedGitFlags))
	for _, f := range p.ExtraDeniedGitFlags {
		if trimmed := strings.TrimSpace(f); trimmed != "" {
			extraDeniedFlags = append(extraDeniedFlags, trimmed)
		}
	}

	rawSubcmds := p.AllowedGitSubcommands
	if len(rawSubcmds) == 0 {
		rawSubcmds = def.AllowedGitSubcommands
	}
	allowedSubcmds := make(map[string]struct{}, len(rawSubcmds))
	for _, sc := range rawSubcmds {
		if trimmed := strings.ToLower(strings.TrimSpace(sc)); trimmed != "" {
			allowedSubcmds[trimmed] = struct{}{}
		}
	}

	rawGHSubcmds := p.AllowedGHSubcommands
	if len(rawGHSubcmds) == 0 {
		rawGHSubcmds = def.AllowedGHSubcommands
	}
	allowedGHSubcmds := make(map[string]struct{}, len(rawGHSubcmds))
	for _, sc := range rawGHSubcmds {
		if trimmed := strings.ToLower(strings.TrimSpace(sc)); trimmed != "" {
			allowedGHSubcmds[trimmed] = struct{}{}
		}
	}

	rawTeaSubcmds := p.AllowedTeaSubcommands
	if len(rawTeaSubcmds) == 0 {
		rawTeaSubcmds = def.AllowedTeaSubcommands
	}
	allowedTeaSubcmds := make(map[string]struct{}, len(rawTeaSubcmds))
	for _, sc := range rawTeaSubcmds {
		if trimmed := strings.ToLower(strings.TrimSpace(sc)); trimmed != "" {
			allowedTeaSubcmds[trimmed] = struct{}{}
		}
	}

	deniedSubcmds := make(map[string]struct{}, len(mandatoryDeniedGitSubcmds)+len(p.ExtraDeniedGitSubcommands))
	for _, sc := range mandatoryDeniedGitSubcmds {
		deniedSubcmds[sc] = struct{}{}
	}
	for _, sc := range p.ExtraDeniedGitSubcommands {
		if trimmed := strings.ToLower(strings.TrimSpace(sc)); trimmed != "" {
			deniedSubcmds[trimmed] = struct{}{}
		}
	}

	return &compiledControlCLIPolicy{
		mode:                  mode,
		allowedCLIs:           allowedCLIs,
		allowedGitGlobalFlags: allowedFlags,
		allowedGitSubcommands: allowedSubcmds,
		allowedGHSubcommands:  allowedGHSubcmds,
		allowedTeaSubcommands: allowedTeaSubcmds,
		extraDeniedGitFlags:   extraDeniedFlags,
		deniedGitSubcommands:  deniedSubcmds,
		gitCommitPolicy:       p.GitCommitPolicy,
		forgeWorkflow:         p.ForgeWorkflow,
	}
}

func (p *compiledControlCLIPolicy) isCLIAllowed(cli string) bool {
	_, ok := p.allowedCLIs[cli]
	return ok
}

func (p *compiledControlCLIPolicy) validateGitArgs(args []string) error {
	return p.validateGitArgsInDir(args, "")
}

func (p *compiledControlCLIPolicy) validateGitArgsInDir(args []string, workDir string) error {
	beforeSubcommand := true
	activeSubcmd := ""
	skipNextVal := false
	for _, arg := range args {
		if skipNextVal {
			skipNextVal = false
			continue
		}
		if arg == "--" {
			if beforeSubcommand {
				return errors.New("git flag -- before subcommand is not allowed in run_control_cli")
			}
			break
		}

		// 1. Mandatory built-in long flags (and unambiguous Git parse-options
		// prefix abbreviations such as `--upl=...` for `--upload-pack`) are
		// ALWAYS blocked anywhere before `--`.
		for _, denied := range mandatoryDeniedGitLongFlags {
			if matchesDeniedLongFlag(arg, denied) {
				return fmt.Errorf("git flag %s is permanently denied in run_control_cli (pass target repository via work_dir instead or use run_bash for non-control-plane git commands)", denied)
			}
		}

		if !beforeSubcommand {
			if activeSubcmd == "rebase" && hasRebaseExecShortFlag(arg) {
				return errors.New("git rebase flag -x (--exec) is permanently denied in run_control_cli")
			}
			if activeSubcmd == "grep" && hasGrepOpenFilesShortFlag(arg) {
				return errors.New("git grep flag -O (--open-files-in-pager) is permanently denied in run_control_cli")
			}
			// Also enforce all user-added flag denials (both long flags, including
			// prefix abbreviations, and short flags) anywhere before `--`.
			for _, denied := range p.extraDeniedGitFlags {
				if matchesFlag(arg, denied) {
					return fmt.Errorf("git flag %s is denied by execution.control_cli policy in run_control_cli", denied)
				}
			}
			if gitPostSubcmdOptionConsumesValue(activeSubcmd, arg) {
				skipNextVal = true
			}
			continue
		}

		// 2. Mandatory built-in short prefix flags (-C, -c) are ALWAYS blocked before subcommand.
		for _, denied := range mandatoryDeniedGitShortFlags {
			if strings.HasPrefix(arg, denied) {
				return fmt.Errorf("git flag %s is permanently denied in run_control_cli (pass target repository via work_dir instead or use run_bash for non-control-plane git commands)", denied)
			}
		}

		// 3. User-appended extra denied flags are ALWAYS blocked before subcommand.
		for _, denied := range p.extraDeniedGitFlags {
			if matchesFlag(arg, denied) {
				return fmt.Errorf("git flag %s is denied by execution.control_cli policy in run_control_cli", denied)
			}
		}

		if strings.HasPrefix(arg, "-") {
			// 4. In default allowlist mode, only explicitly allowlisted safe global flags are permitted.
			if p.mode == ControlCLIPolicyAllowlist {
				if _, ok := p.allowedGitGlobalFlags[arg]; !ok {
					return fmt.Errorf("git global flag %q is not permitted by execution.control_cli policy (default allowlist mode permits only safe flags such as --no-pager/--version/--help; adjust execution.control_cli in config if needed)", arg)
				}
			}
			continue
		}

		// First non-flag token is the git subcommand: enforce mandatory + user-appended denylist first,
		// then enforce subcommand allowlist in default allowlist mode (blocking arbitrary .git/config aliases).
		subcmd := strings.ToLower(arg)
		if _, denied := p.deniedGitSubcommands[subcmd]; denied {
			return fmt.Errorf("git subcommand %q is not allowed in run_control_cli (git config is permanently blocked; other blocked subcommands can be reviewed against execution.control_cli)", arg)
		}
		if p.mode == ControlCLIPolicyAllowlist {
			if _, ok := p.allowedGitSubcommands[subcmd]; !ok {
				return fmt.Errorf("git subcommand %q is not permitted by execution.control_cli allowlist (configure execution.control_cli.allowed_git_subcommands if needed)", arg)
			}
		}
		activeSubcmd = subcmd
		beforeSubcommand = false
	}
	if err := validateCLIFilePathFlagsInDir("git", args, workDir); err != nil {
		return err
	}
	return nil
}

// hasRebaseExecShortFlag reports whether arg is `-x` (or a bundled short flag
// containing `-x`, such as `-ix`) for `git rebase`, while avoiding false positives
// on value-taking short flags such as `-Xsubtree=prefix`.
func hasRebaseExecShortFlag(arg string) bool {
	if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") || len(arg) < 2 {
		return false
	}
	for _, ch := range arg[1:] {
		switch ch {
		case 'x':
			return true
		case 'X', 's', 'S', 'C':
			// These short flags consume the remainder of the token as their argument.
			return false
		}
	}
	return false
}

// validateGHArgs enforces immutable security constraints on control-plane `gh`
// invocations, blocking subcommands that install/execute arbitrary binaries,
// mutate host configuration or shell aliases, or exfiltrate/mutate credentials.
func (p *compiledControlCLIPolicy) validateGHArgs(args []string) error {
	return p.validateGHArgsInDir(args, "")
}

func (p *compiledControlCLIPolicy) validateGHArgsInDir(args []string, workDir string) error {
	var positionals []string
	dashIdx := -1
	skipNext := false
	for i, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "--" {
			if len(positionals) == 0 {
				return errors.New("leading '--' before gh subcommand is not allowed in run_control_cli")
			}
			dashIdx = i
			break
		}
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			flagName, _, hasEq := strings.Cut(arg, "=")
			switch flagName {
			case "-h", "--help", "--version":
				continue
			case "-R", "--repo", "-H", "--hostname":
				if !hasEq {
					skipNext = true
				}
				continue
			default:
				// Reject unknown flags before the top-level subcommand (or between
				// "auth" and its subcommand) so value-taking global flags cannot shift
				// positional detection and bypass denied subcommands.
				if len(positionals) == 0 || (len(positionals) == 1 && positionals[0] == "auth") {
					return fmt.Errorf("gh global flag %q before subcommand is not permitted in run_control_cli", arg)
				}
				continue
			}
		}
		positionals = append(positionals, strings.ToLower(arg))
		if len(positionals) >= 2 {
			break
		}
	}
	if dashIdx == -1 {
		for i, raw := range args {
			if strings.TrimSpace(raw) == "--" {
				dashIdx = i
				break
			}
		}
	}
	if err := validateCLIFilePathFlagsInDir("gh", args, workDir); err != nil {
		return err
	}
	if len(positionals) == 0 {
		return nil
	}
	cmd1 := positionals[0]
	if reason, denied := mandatoryDeniedGHSubcmds[cmd1]; denied {
		return fmt.Errorf("gh subcommand %q is permanently denied in run_control_cli (%s)", cmd1, reason)
	}
	if p.mode == ControlCLIPolicyAllowlist {
		if _, ok := p.allowedGHSubcommands[cmd1]; !ok {
			return fmt.Errorf("gh subcommand %q is not permitted by execution.control_cli allowlist (configure execution.control_cli.allowed_gh_subcommands if needed)", cmd1)
		}
	}
	if cmd1 == "repo" && len(positionals) >= 2 && positionals[1] == "clone" && dashIdx >= 0 {
		return errors.New("gh repo clone '--' git-flag passthrough is not permitted in run_control_cli")
	}
	if cmd1 == "gist" && len(positionals) >= 2 && positionals[1] == "clone" && dashIdx >= 0 {
		return errors.New("gh gist clone '--' git-flag passthrough is not permitted in run_control_cli")
	}
	if cmd1 == "auth" {
		if len(positionals) >= 2 && positionals[1] != "status" {
			return fmt.Errorf("gh subcommand %q is permanently denied in run_control_cli (only read-only 'gh auth status' is permitted)", "auth "+positionals[1])
		}
		if dashIdx >= 0 {
			return errors.New("gh auth '--' passthrough is not permitted in run_control_cli")
		}
		for _, raw := range args {
			arg := strings.TrimSpace(raw)
			if arg == "--" {
				break
			}
			if arg == "--show-token" || strings.HasPrefix(arg, "--show-token=") || hasGHAuthShowTokenShortFlag(arg) {
				return errors.New("gh auth status flag --show-token (-t) is permanently denied in run_control_cli")
			}
		}
	}
	return nil
}

// hasGrepOpenFilesShortFlag reports whether arg is `-O` (or a bundled short flag
// containing `-O`, such as `-nO` or `-Osh`) for `git grep`, while avoiding false
// positives on value-taking short flags such as `-eFOO` or `-fOPEN`.
func hasGrepOpenFilesShortFlag(arg string) bool {
	if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") || len(arg) < 2 {
		return false
	}
	for _, ch := range arg[1:] {
		switch ch {
		case 'O':
			return true
		case 'e', 'f', 'A', 'B', 'C', 'm':
			return false
		}
	}
	return false
}

// hasGHAuthShowTokenShortFlag reports whether arg is `-t` (or a bundled short flag
// containing `-t`) for `gh auth status`, avoiding false positives on `-h`/`-R`/`-H` values.
func hasGHAuthShowTokenShortFlag(arg string) bool {
	if !strings.HasPrefix(arg, "-") || strings.HasPrefix(arg, "--") || len(arg) < 2 {
		return false
	}
	for _, ch := range arg[1:] {
		switch ch {
		case 't':
			return true
		case 'h', 'H', 'R':
			return false
		}
	}
	return false
}

// validateTeaArgs enforces immutable security constraints on control-plane `tea`
// invocations, blocking credential inspection/mutation and external launcher subcommands.
func (p *compiledControlCLIPolicy) validateTeaArgs(args []string) error {
	return p.validateTeaArgsInDir(args, "")
}

func (p *compiledControlCLIPolicy) validateTeaArgsInDir(args []string, workDir string) error {
	//Why: Permanently reject `tea --config` anywhere before `--` so callers cannot override
	// prepareTea's isolated XDG_CONFIG_HOME or point tea at host config files outside the workspace.
	for _, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "--" {
			break
		}
		if arg == "--config" || strings.HasPrefix(arg, "--config=") {
			return errors.New("tea flag --config is permanently denied in run_control_cli to preserve control-plane credential isolation")
		}
	}
	skipNext := false
	for _, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "--" {
			return errors.New("leading '--' before tea subcommand is not allowed in run_control_cli")
		}
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			flagName, _, hasEq := strings.Cut(arg, "=")
			switch flagName {
			case "-h", "--help", "-v", "--version":
				continue
			case "-l", "--login", "-r", "--repo", "-o", "--output":
				if !hasEq {
					skipNext = true
				}
				continue
			default:
				return fmt.Errorf("tea global flag %q before subcommand is not permitted in run_control_cli", arg)
			}
		}
		cmd1 := strings.ToLower(arg)
		if reason, denied := mandatoryDeniedTeaSubcmds[cmd1]; denied {
			return fmt.Errorf("tea subcommand %q is permanently denied in run_control_cli (%s)", cmd1, reason)
		}
		if p.mode == ControlCLIPolicyAllowlist {
			if _, ok := p.allowedTeaSubcommands[cmd1]; !ok {
				return fmt.Errorf("tea subcommand %q is not permitted by execution.control_cli allowlist (configure execution.control_cli.allowed_tea_subcommands if needed)", cmd1)
			}
		}
		break
	}
	if err := validateCLIFilePathFlagsInDir("tea", args, workDir); err != nil {
		return err
	}
	return nil
}

func isOutsideWorkspaceFilePathInDir(raw, workDir string) (bool, string) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return false, ""
	}
	if strings.HasPrefix(v, "@") {
		v = strings.TrimSpace(v[1:])
	}
	if v == "" || v == "-" {
		return false, ""
	}
	if filepath.IsAbs(v) || strings.HasPrefix(v, "~") {
		return true, "must be a relative path inside the repository workspace"
	}
	clean := filepath.Clean(v)
	slashed := filepath.ToSlash(clean)
	if slashed == ".." || strings.HasPrefix(slashed, "../") {
		return true, "must not escape the repository workspace"
	}
	if workDir == "" {
		return false, ""
	}
	rootDir := filepath.Clean(workDir)
	if resolved, err := filepath.EvalSymlinks(rootDir); err == nil {
		rootDir = resolved
	}
	if slashed != "." {
		parts := strings.Split(slashed, "/")
		cur := rootDir
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			fi, err := os.Lstat(cur)
			if err != nil {
				if os.IsNotExist(err) {
					break
				}
				return true, "could not verify path containment"
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return true, "must not traverse or target symlinks"
			}
		}
	}
	rel, err := filepath.Rel(rootDir, filepath.Join(rootDir, clean))
	if err != nil {
		return true, "could not verify path containment"
	}
	relSlashed := filepath.ToSlash(rel)
	if relSlashed == ".." || strings.HasPrefix(relSlashed, "../") {
		return true, "must not escape the repository workspace"
	}
	return false, ""
}

func validateCLIFilePathFlags(cli string, args []string) error {
	return validateCLIFilePathFlagsInDir(cli, args, "")
}

// ghFirstSubcommand extracts the top-level gh subcommand while skipping values of
// allowed value-taking global flags (-R/--repo, -H/--hostname).
// Why: A naive scan that stops at the first non-flag token mistakes the value of
// `-R org/repo` for the subcommand, causing subcommand-specific short-flag checks
// (such as `secret`/`variable` `-f`) to be bypassed.
func ghFirstSubcommand(args []string) string {
	skipNext := false
	for _, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "--" {
			return ""
		}
		if skipNext {
			skipNext = false
			continue
		}
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			flagName, _, hasEq := strings.Cut(arg, "=")
			if !hasEq && (flagName == "-R" || flagName == "--repo" || flagName == "-H" || flagName == "--hostname") {
				skipNext = true
			}
			continue
		}
		return strings.ToLower(arg)
	}
	return ""
}

func teaFirstSubcommand(args []string) string {
	skipNext := false
	for _, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "" {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(arg, "-") {
			flagName, _, hasEq := strings.Cut(arg, "=")
			if !hasEq && (flagName == "-l" || flagName == "--login" || flagName == "-r" || flagName == "--repo" || flagName == "-R" || flagName == "--remote" || flagName == "-o" || flagName == "--output") {
				skipNext = true
			}
			continue
		}
		return strings.ToLower(arg)
	}
	return ""
}

func validateCLIFilePathFlagsInDir(cli string, args []string, workDir string) error {
	checkVal := func(flagName, val string) error {
		if bad, reason := isOutsideWorkspaceFilePathInDir(val, workDir); bad {
			return fmt.Errorf("%s flag %s %s (%q)", cli, flagName, reason, val)
		}
		return nil
	}
	checkForgeVal := func(flagName, val string) error {
		//Why: tea releases --assets/-a accepts comma-separated file paths, so each
		// element must be validated individually against the workspace boundary.
		if cli == "tea" && (flagName == "--assets" || flagName == "-a") {
			for _, part := range strings.Split(val, ",") {
				if err := checkVal(flagName, strings.TrimSpace(part)); err != nil {
					return err
				}
			}
			return nil
		}
		return checkVal(flagName, val)
	}
	gitLongFileFlags := []string{"--file", "--template"}
	gitShortFileFlags := map[byte]bool{'F': true, 't': true}
	forgeLongFileFlags := []string{
		"--field", "--file", "--body-file", "--notes-file", "--note-file",
		"--input", "--template", "--description-file", "--output",
		"--env-file", "--source", "--config",
		"--dir", "--destination", "--assets",
	}
	forgeShortFileFlags := map[byte]bool{'F': true, 't': true, 'o': true, 'O': true, 'D': true}
	switch cli {
	case "gh":
		firstPos := ghFirstSubcommand(args)
		if firstPos == "secret" || firstPos == "variable" {
			forgeShortFileFlags['f'] = true
		}
		if firstPos == "gist" {
			forgeLongFileFlags = append(forgeLongFileFlags, "--add")
			forgeShortFileFlags['a'] = true
		}
	case "tea":
		firstPos := teaFirstSubcommand(args)
		if firstPos == "releases" || firstPos == "release" || firstPos == "r" {
			forgeShortFileFlags['a'] = true
		}
	}

	normalizeForgeVal := func(val string) string {
		// For gh api -F/--field key=@/path, extract the value after =@.
		if _, atPath, ok := strings.Cut(val, "=@"); ok {
			return "@" + atPath
		}
		return val
	}

	matchLongList := func(arg string, list []string, allowPrefixAbbrev bool) (string, bool) {
		flagName, _, _ := strings.Cut(arg, "=")
		for _, lf := range list {
			if allowPrefixAbbrev {
				if matchesDeniedLongFlag(arg, lf) {
					return lf, true
				}
			} else {
				//Why: Cobra/urfave flags in gh and tea do not support Git-style
				// prefix abbreviation; exact matching prevents --note from colliding with --notes-file.
				if flagName == lf {
					return lf, true
				}
			}
		}
		return "", false
	}

	var longFileFlags []string
	var shortFileFlags map[byte]bool
	isForge := false
	switch cli {
	case "git":
		longFileFlags = gitLongFileFlags
		shortFileFlags = gitShortFileFlags
	case "gh", "tea":
		longFileFlags = forgeLongFileFlags
		shortFileFlags = forgeShortFileFlags
		isForge = true
	}

	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			_, eqVal, hasEq := strings.Cut(arg, "=")
			if matched, ok := matchLongList(arg, longFileFlags, !isForge); ok {
				val := eqVal
				if !hasEq && i+1 < len(args) {
					val = args[i+1]
					i++
				}
				if isForge {
					val = normalizeForgeVal(val)
					if err := checkForgeVal(matched, val); err != nil {
						return err
					}
				} else if err := checkVal(matched, val); err != nil {
					return err
				}
			}
			continue
		}
		// Short option or short-option cluster (e.g. -F/path, -sF/path, -iF body=@/path).
		shorts := arg[1:]
		for j := 0; j < len(shorts); j++ {
			ch := shorts[j]
			if !shortFileFlags[ch] {
				continue
			}
			flagName := "-" + string(ch)
			var val string
			if j+1 < len(shorts) {
				val = shorts[j+1:]
				val = strings.TrimPrefix(val, "=")
			} else if i+1 < len(args) {
				val = args[i+1]
				i++
			}
			if isForge {
				val = normalizeForgeVal(val)
				if err := checkForgeVal(flagName, val); err != nil {
					return err
				}
			} else if err := checkVal(flagName, val); err != nil {
				return err
			}
			break
		}
	}
	// Reject positional outside-workspace or symlink paths on gh subcommands that read/write local paths.
	if cli == "gh" {
		ghValueFlags := map[string]bool{
			"-R": true, "--repo": true, "-H": true, "--hostname": true,
			"-F": true, "--field": true, "-f": true, "--raw-field": true,
			"-t": true, "--title": true, "-b": true, "--body": true,
			"--body-file": true, "--notes": true, "--notes-file": true,
			"--target": true, "--input": true, "--template": true,
			"--description-file": true, "-o": true, "-O": true, "--output": true,
			"--config": true, "-X": true, "--method": true, "--header": true,
			"-q": true, "--jq": true, "--cache": true, "--preview": true,
			"-d": true, "--desc": true, "--filename": true,
			"-D": true, "--dir": true, "--destination": true,
			"-a": true, "--add": true, "-r": true, "--remove": true,
			"--branch": true, "--depth": true, "--upstream-remote-name": true, "-u": true,
		}
		var pos []string
		afterDoubleDash := false
		for i := 0; i < len(args); i++ {
			arg := strings.TrimSpace(args[i])
			if afterDoubleDash {
				pos = append(pos, arg)
				continue
			}
			if arg == "--" {
				afterDoubleDash = true
				continue
			}
			if strings.HasPrefix(arg, "-") {
				flagName, _, hasEq := strings.Cut(arg, "=")
				if !hasEq && ghValueFlags[flagName] && i+1 < len(args) {
					i++
				}
				continue
			}
			pos = append(pos, arg)
		}
		//Why: Validate all remaining positionals from pos[2:] (skipping URLs) rather than
		// only a fixed index like pos[3], so an unrecognized value-taking flag can never
		// shift a clone destination or asset path past boundary validation.
		if len(pos) >= 3 && strings.EqualFold(pos[0], "release") && (strings.EqualFold(pos[1], "create") || strings.EqualFold(pos[1], "upload")) {
			for _, asset := range pos[2:] {
				assetPath, _, _ := strings.Cut(asset, "#")
				if bad, reason := isOutsideWorkspaceFilePathInDir(assetPath, workDir); bad {
					return fmt.Errorf("gh release %s asset path %s (%q)", pos[1], reason, assetPath)
				}
			}
		}
		if len(pos) >= 3 && strings.EqualFold(pos[0], "repo") && strings.EqualFold(pos[1], "clone") {
			for _, candidate := range pos[2:] {
				if strings.Contains(candidate, "://") {
					continue
				}
				if bad, reason := isOutsideWorkspaceFilePathInDir(candidate, workDir); bad {
					return fmt.Errorf("gh repo clone destination %s (%q)", reason, candidate)
				}
			}
		}
		if len(pos) >= 3 && strings.EqualFold(pos[0], "gist") && strings.EqualFold(pos[1], "create") {
			for _, gistFile := range pos[2:] {
				if bad, reason := isOutsideWorkspaceFilePathInDir(gistFile, workDir); bad {
					return fmt.Errorf("gh gist create file path %s (%q)", reason, gistFile)
				}
			}
		}
		if len(pos) >= 3 && strings.EqualFold(pos[0], "gist") && strings.EqualFold(pos[1], "edit") {
			for _, gistFile := range pos[2:] {
				if bad, reason := isOutsideWorkspaceFilePathInDir(gistFile, workDir); bad {
					return fmt.Errorf("gh gist edit file path %s (%q)", reason, gistFile)
				}
			}
		}
		if len(pos) >= 3 && strings.EqualFold(pos[0], "gist") && strings.EqualFold(pos[1], "clone") {
			for _, candidate := range pos[2:] {
				if strings.Contains(candidate, "://") {
					continue
				}
				if bad, reason := isOutsideWorkspaceFilePathInDir(candidate, workDir); bad {
					return fmt.Errorf("gh gist clone destination %s (%q)", reason, candidate)
				}
			}
		}
	}
	return nil
}

// matchesDeniedLongFlag reports whether arg matches a denied long flag `--foo`
// either exactly, with `=value`, or via a Git parse-options prefix abbreviation
// (e.g., `--upl=/tmp/evil` for `--upload-pack`).
func matchesDeniedLongFlag(arg, denied string) bool {
	if !strings.HasPrefix(denied, "--") || !strings.HasPrefix(arg, "--") || arg == "--" {
		return false
	}
	flagName, _, _ := strings.Cut(arg, "=")
	if len(flagName) <= 2 {
		return false
	}
	return strings.HasPrefix(denied, flagName)
}

func matchesFlag(arg, flag string) bool {
	if strings.HasPrefix(flag, "--") {
		return matchesDeniedLongFlag(arg, flag)
	}
	if arg == flag {
		return true
	}
	if strings.HasPrefix(flag, "-") && len(flag) == 2 {
		return strings.HasPrefix(arg, flag)
	}
	return false
}

// errControlCLINotAllowed builds a clear error when a CLI is not in AllowedCLIs.
func errControlCLINotAllowed(cli string) error {
	if strings.TrimSpace(cli) == "" {
		return errors.New("cli cannot be empty in run_control_cli; specify an allowlisted CLI such as gh, tea, or git")
	}
	return fmt.Errorf("cli %q is not allowed by execution.control_cli in run_control_cli (use run_bash/start_bg for workspace/container commands instead)", cli)
}

// gitPostSubcmdOptionConsumesValue reports whether arg (a flag token appearing after
// subcmd without an inline '=') genuinely consumes the next argument token as its value.
//
// Why: A subcommand-agnostic heuristic cannot distinguish short flags whose semantics flip
// across git subcommands (e.g., -m is value-taking in commit/tag but boolean in log/show/
// diff/rebase; -S is pickaxe in log/show/diff but optional-attached --gpg-sign in rebase).
// Using an explicit per-subcommand allowlist guarantees boolean or optional-attached flags
// can never swallow a following mandatory-denied flag (--output, --exec) while keeping
// common git workflows ergonomic. Optional-argument (OPTARG) flags such as --pretty,
// --format, --relative, --contains, --merged, and --points-at are intentionally excluded
// because Git allows them without a following value token.
func gitPostSubcmdOptionConsumesValue(subcmd, arg string) bool {
	if !strings.HasPrefix(arg, "-") || arg == "-" || strings.Contains(arg, "=") {
		return false
	}
	switch subcmd {
	case "commit":
		return commitOptionConsumesNextArg(arg)
	case "tag":
		switch arg {
		case "-m", "--message", "-F", "--file", "-u", "--local-user",
			"--cleanup", "--sort", "--format":
			return true
		}
		return false
	case "notes":
		switch arg {
		case "-m", "--message", "-F", "--file", "-C", "--reuse-message",
			"-c", "--reedit-message", "--ref":
			return true
		}
		return false
	case "stash":
		switch arg {
		case "-m", "--message", "--pathspec-from-file":
			return true
		}
		return false
	case "log", "rev-list", "shortlog", "whatchanged":
		switch arg {
		case "--grep", "--author", "--committer", "--since", "--after",
			"--until", "--before", "--date",
			"-n", "--max-count", "--skip", "-L", "-S", "-G":
			return true
		}
		return false
	case "show", "diff":
		switch arg {
		case "--date", "-U", "--unified",
			"-L", "-S", "-G", "--src-prefix", "--dst-prefix":
			return true
		}
		return false
	case "rebase":
		switch arg {
		case "--onto", "--strategy", "--strategy-option", "-X", "--empty", "--whitespace":
			return true
		}
		return false
	case "merge", "cherry-pick", "revert":
		switch arg {
		case "-m", "--message", "-F", "--file", "--strategy", "--strategy-option", "-X", "--into-name":
			return true
		}
		return false
	case "branch":
		switch arg {
		case "--sort", "--format", "--set-upstream-to", "-u":
			return true
		}
		return false
	case "checkout", "switch":
		switch arg {
		case "-b", "-B", "-c", "-C", "--orphan", "--conflict":
			return true
		}
		return false
	case "grep":
		switch arg {
		case "-e", "-f", "--max-depth", "-A", "-B", "-C", "--threads":
			return true
		}
		return false
	}
	// Fallback for other subcommands: only unambiguous long value-taking text flags.
	switch arg {
	case "--message", "--author", "--date", "--trailer", "--grep":
		return true
	}
	return false
}

// validateControlCLIRepoScope enforces that control-plane CLI invocations (gh, tea, git)
// cannot escape the resolved canonical project (<host>/<owner>/<repo>) via cross-repo or
// cross-host flags (-R/--repo/-r, --hostname/-H, --login/-l), gh api repos/<o>/<r> paths,
// or explicit git remote URLs, regardless of whether forge PR gating is enabled.
//
// Why: Per-client RBAC allowed_projects authorizes work_dir/project on the workspace plane;
// without target scoping on run_control_cli, a project-restricted client could invoke gh/tea/git
// against another repository using instance control-plane credentials.
func validateControlCLIRepoScope(cli, project string, args []string, creds *ControlCredentials) error {
	expectedHost, owner, repo, splitErr := splitHostOwnerRepo(project)
	if splitErr != nil {
		return nil
	}
	expectedHost = strings.ToLower(expectedHost)
	expectedSlug := strings.ToLower(owner + "/" + repo)

	switch cli {
	case "gh":
		subAction := ghFirstSubcommand(args)
		hostFlags := extractAllFlagValuesFor("gh", subAction, args, "--hostname")
		for i := 0; i < len(args); i++ {
			arg := args[i]
			if arg == "--" || !strings.HasPrefix(arg, "-") {
				break
			}
			if arg == "-H" && i+1 < len(args) {
				hostFlags = append(hostFlags, args[i+1])
				i++
			} else if strings.HasPrefix(arg, "-H=") {
				hostFlags = append(hostFlags, strings.TrimPrefix(arg, "-H="))
			} else if strings.HasPrefix(arg, "-H") && len(arg) > 2 {
				hostFlags = append(hostFlags, arg[2:])
			} else if !strings.Contains(arg, "=") && forgeFlagConsumesNextArgFor("gh", subAction, arg) {
				i++
			}
		}
		for _, rawHost := range hostFlags {
			h := strings.ToLower(strings.TrimSpace(rawHost))
			if h != "" && h != expectedHost {
				return fmt.Errorf("run_control_cli blocked cross-host gh --hostname %q for project %q: run inside the target repository work_dir instead", rawHost, project)
			}
		}
		for _, rawFlag := range extractAllFlagValuesFor("gh", subAction, args, "--repo", "-R") {
			if err := validateRepoFlagMatchesProject("gh", project, expectedHost, expectedSlug, rawFlag); err != nil {
				return err
			}
		}
		if subAction == "api" {
			if err := validateGHAPIRepoScope(project, expectedSlug, args); err != nil {
				return err
			}
		}
	case "tea":
		subAction := teaFirstSubcommand(args)
		for _, rawLogin := range extractAllFlagValuesFor("tea", subAction, args, "--login", "-l") {
			l := strings.ToLower(strings.TrimSpace(rawLogin))
			if l == "" {
				continue
			}
			matched := l == expectedHost
			if creds != nil {
				matched = creds.GiteaLoginMatchesHost(l, expectedHost)
			}
			if !matched {
				return fmt.Errorf("run_control_cli blocked cross-host tea --login %q for project %q: run inside the target repository work_dir instead", rawLogin, project)
			}
		}
		for _, rawFlag := range extractAllFlagValuesFor("tea", subAction, args, "--repo", "-R", "-r") {
			if err := validateRepoFlagMatchesProject("tea", project, expectedHost, expectedSlug, rawFlag); err != nil {
				return err
			}
		}
	case "git":
		for _, rawArg := range args {
			arg := strings.TrimSpace(rawArg)
			if arg == "" || strings.HasPrefix(arg, "-") {
				continue
			}
			if !looksLikeGitRemoteURL(arg) {
				continue
			}
			urlHost, urlOwner, urlRepo, _, err := parseCanonicalCloneURLWithPolicy(arg, newCloneHostPolicy([]string{expectedHost}, []string{expectedHost}, true))
			if err != nil {
				return fmt.Errorf("run_control_cli blocked unparseable or cross-project git remote URL %q for project %q", arg, project)
			}
			urlSlug := strings.ToLower(urlOwner + "/" + urlRepo)
			if strings.ToLower(urlHost) != expectedHost || urlSlug != expectedSlug {
				return fmt.Errorf("run_control_cli blocked cross-repository git remote URL %q for project %q: run inside the target repository work_dir instead", arg, project)
			}
		}
	}
	return nil
}

func validateRepoFlagMatchesProject(cli, project, expectedHost, expectedSlug, rawFlag string) error {
	repoFlag := strings.TrimSpace(rawFlag)
	if repoFlag == "" {
		return nil
	}
	normFlag := strings.TrimSuffix(strings.Trim(strings.ToLower(repoFlag), "/"), ".git")
	if strings.Contains(normFlag, "://") {
		return fmt.Errorf("run_control_cli blocked cross-repository %s --repo %q for project %q: run inside the target repository work_dir instead", cli, repoFlag, project)
	}
	parts := strings.Split(normFlag, "/")
	var flagHost, flagSlug string
	switch len(parts) {
	case 2:
		flagSlug = parts[0] + "/" + parts[1]
	case 3:
		flagHost = parts[0]
		flagSlug = parts[1] + "/" + parts[2]
	default:
		return fmt.Errorf("run_control_cli blocked cross-repository %s --repo %q for project %q: run inside the target repository work_dir instead", cli, repoFlag, project)
	}
	if flagSlug != expectedSlug || (flagHost != "" && flagHost != expectedHost) {
		return fmt.Errorf("run_control_cli blocked cross-repository %s --repo %q for project %q: run inside the target repository work_dir instead", cli, repoFlag, project)
	}
	return nil
}

func validateGHAPIRepoScope(project, expectedSlug string, args []string) error {
	skipNext := false
	for _, raw := range args {
		arg := strings.TrimSpace(raw)
		if arg == "" || arg == "--" {
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if !strings.Contains(arg, "=") && forgeFlagConsumesNextArgFor("gh", "api", arg) {
				skipNext = true
			}
			continue
		}
		if strings.EqualFold(arg, "api") {
			continue
		}
		ep := strings.TrimPrefix(arg, "/")
		if strings.HasPrefix(strings.ToLower(ep), "repos/") {
			rest := ep[len("repos/"):]
			parts := strings.Split(rest, "/")
			if len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
				// Allow gh's built-in {owner}/{repo} placeholders (resolved from work_dir).
				if strings.EqualFold(parts[0], "{owner}") && strings.EqualFold(parts[1], "{repo}") {
					continue
				}
				slug := strings.ToLower(parts[0] + "/" + parts[1])
				if slug != expectedSlug {
					return fmt.Errorf("run_control_cli blocked cross-repository gh api endpoint %q for project %q: run inside the target repository work_dir instead", arg, project)
				}
			}
		}
	}
	return nil
}

func looksLikeGitRemoteURL(arg string) bool {
	lower := strings.ToLower(arg)
	if strings.Contains(lower, "://") {
		return true
	}
	// SCP-style git remote: user@host:owner/repo(.git)
	atIdx := strings.IndexByte(arg, '@')
	colonIdx := strings.IndexByte(arg, ':')
	return atIdx > 0 && colonIdx > atIdx+1 && !strings.Contains(arg[:atIdx], "/")
}
