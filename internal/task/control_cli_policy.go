package task

import (
	"errors"
	"fmt"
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
	"cherry-pick", "worktree", "describe", "shortlog",
	"blame", "grep", "rm", "mv", "clean", "revert",
	"diff-tree", "diff-index", "diff-files", "merge-base", "init",
}

type ControlCLIPolicy struct {
	PolicyMode                ControlCLIPolicyMode
	AllowedCLIs               []string
	AllowedGitGlobalFlags     []string
	AllowedGitSubcommands     []string
	ExtraDeniedGitFlags       []string
	ExtraDeniedGitSubcommands []string
}

// DefaultControlCLIPolicy returns the secure default allowlist policy.
func DefaultControlCLIPolicy() ControlCLIPolicy {
	return ControlCLIPolicy{
		PolicyMode:            ControlCLIPolicyAllowlist,
		AllowedCLIs:           []string{"gh", "tea", "git"},
		AllowedGitGlobalFlags: []string{"--no-pager", "-P", "--version", "-v", "--help", "-h"},
		AllowedGitSubcommands: append([]string(nil), DefaultAllowedGitSubcommands...),
	}
}

type compiledControlCLIPolicy struct {
	mode                  ControlCLIPolicyMode
	allowedCLIs           map[string]struct{}
	allowedGitGlobalFlags map[string]struct{}
	allowedGitSubcommands map[string]struct{}
	extraDeniedGitFlags   []string
	deniedGitSubcommands  map[string]struct{}
}

// Immutable built-in denylist entries that can never be removed by user configuration.
var (
	mandatoryDeniedGitLongFlags  = []string{"--git-dir", "--work-tree", "--config-env", "--exec-path", "--ext-diff"}
	mandatoryDeniedGitShortFlags = []string{"-C", "-c"}
	mandatoryDeniedGitSubcmds    = []string{"config"}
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
		extraDeniedGitFlags:   extraDeniedFlags,
		deniedGitSubcommands:  deniedSubcmds,
	}
}

func (p *compiledControlCLIPolicy) isCLIAllowed(cli string) bool {
	_, ok := p.allowedCLIs[cli]
	return ok
}

func (p *compiledControlCLIPolicy) validateGitArgs(args []string) error {
	beforeSubcommand := true
	for _, arg := range args {
		if arg == "--" {
			break
		}

		// 1. Mandatory built-in long flags are ALWAYS blocked anywhere before `--`.
		for _, denied := range mandatoryDeniedGitLongFlags {
			if arg == denied || strings.HasPrefix(arg, denied+"=") {
				return fmt.Errorf("git flag %s is permanently denied in run_control_cli (pass target repository via work_dir instead or use run_bash for non-control-plane git commands)", denied)
			}
		}

		if !beforeSubcommand {
			// Also enforce user-added long-flag denials anywhere before `--`.
			for _, denied := range p.extraDeniedGitFlags {
				if strings.HasPrefix(denied, "--") && (arg == denied || strings.HasPrefix(arg, denied+"=")) {
					return fmt.Errorf("git flag %s is denied by execution.control_cli policy in run_control_cli", denied)
				}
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
		beforeSubcommand = false
	}
	return nil
}

func matchesFlag(arg, flag string) bool {
	if arg == flag {
		return true
	}
	if strings.HasPrefix(flag, "--") {
		return strings.HasPrefix(arg, flag+"=")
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
