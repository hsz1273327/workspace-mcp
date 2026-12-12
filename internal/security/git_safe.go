package security

import (
	"os"
	"strings"
)

// SafeGitArgs returns hardened global git CLI flags that MUST be prepended to every
// control-plane git invocation. They override dangerous repository-local .git/config
// and .git/hooks execution vectors (core.hooksPath, core.fsmonitor, core.pager,
// core.sshCommand, core.editor, sequence.editor, core.askPass, core.gitProxy,
// core.alternateRefsCommand, protocol.ext.allow) so a malicious repository or
// compromised DevContainer cannot trigger arbitrary command execution on the control plane.
//
// When readOnly is true, --no-optional-locks is included to avoid acquiring optional
// index locks during read-only inspection (e.g. git status, git diff, git show).
func SafeGitArgs(readOnly bool) []string {
	args := make([]string, 0, 21)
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
	)
	return args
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

// InjectNoExtDiff inserts --no-ext-diff immediately after diff-capable git subcommands
// (diff, show, log, diff-tree, diff-index, diff-files) — even when preceded by global
// flags such as --no-pager or -P — so a poisoned repo-local diff.external setting
// cannot execute arbitrary binaries on the control plane.
func InjectNoExtDiff(subcommandArgs []string) []string {
	idx := findGitSubcommandIndex(subcommandArgs)
	if idx < 0 {
		return subcommandArgs
	}
	switch strings.ToLower(strings.TrimSpace(subcommandArgs[idx])) {
	case "diff", "show", "log", "diff-tree", "diff-index", "diff-files":
		out := make([]string, 0, len(subcommandArgs)+1)
		out = append(out, subcommandArgs[:idx+1]...)
		out = append(out, "--no-ext-diff")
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
