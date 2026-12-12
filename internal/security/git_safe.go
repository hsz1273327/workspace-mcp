package security

import (
	"os"
	"strings"
)

// SafeGitArgs returns hardened global git CLI flags that MUST be prepended to every
// control-plane git invocation. They override dangerous repository-local .git/config
// and .git/hooks execution vectors (core.hooksPath, core.fsmonitor, core.pager,
// core.sshCommand, core.editor, protocol.ext.allow) so a malicious repository or
// compromised DevContainer cannot trigger arbitrary command execution on the control plane.
//
// When readOnly is true, --no-optional-locks is included to avoid acquiring optional
// index locks during read-only inspection (e.g. git status, git diff, git show).
func SafeGitArgs(readOnly bool) []string {
	args := make([]string, 0, 15)
	if readOnly {
		args = append(args, "--no-optional-locks")
	}
	args = append(args,
		"-c", "core.hooksPath="+os.DevNull,
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.sshCommand=ssh",
		"-c", "core.editor=false",
		"-c", "protocol.ext.allow=never",
	)
	return args
}

// InjectNoExtDiff inserts --no-ext-diff immediately after diff-capable git subcommands
// (diff, show, log, diff-tree, diff-index, diff-files) so a poisoned repo-local
// diff.external setting cannot execute arbitrary binaries on the control plane.
func InjectNoExtDiff(subcommandArgs []string) []string {
	if len(subcommandArgs) == 0 {
		return subcommandArgs
	}
	switch strings.ToLower(strings.TrimSpace(subcommandArgs[0])) {
	case "diff", "show", "log", "diff-tree", "diff-index", "diff-files":
		out := make([]string, 0, len(subcommandArgs)+1)
		out = append(out, subcommandArgs[0], "--no-ext-diff")
		out = append(out, subcommandArgs[1:]...)
		return out
	default:
		return subcommandArgs
	}
}

// IsReadOnlyGitSubcommand reports whether the leading git subcommand is purely read-only
// and safe to run with --no-optional-locks.
func IsReadOnlyGitSubcommand(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "status", "diff", "log", "show", "rev-parse", "ls-files", "diff-tree", "diff-index", "diff-files", "branch", "tag":
		return true
	default:
		return false
	}
}
