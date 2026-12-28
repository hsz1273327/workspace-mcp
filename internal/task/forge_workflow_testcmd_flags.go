package task

import (
	"path"
	"strconv"
	"strings"
)

// allowedStandaloneRunnerFlag enforces a minimal, side-effect-free allowlist per
// test/lint runner. Config-file overrides, directory redirections, and optional-arg
// GNU/argparse flags are intentionally excluded so static test-evidence validation
// never chases tool-specific CLI semantics.
func allowedStandaloneRunnerFlag(cmd, flag string) (takesArg, ok bool) {
	if flag == "--watch=false" {
		return false, true
	}
	name, hasEq := splitFlagName(flag)
	switch cmd {
	case "tsc":
		switch name {
		case "--noEmit", "--strict", "--pretty", "--skipLibCheck":
			return false, !hasEq
		}
		return false, false
	case "vitest", "jest", "playwright", "cypress":
		switch name {
		case "--run", "--runInBand", "--ci", "--no-cache", "--silent", "--verbose", "--color", "--no-color", "--bail":
			return false, !hasEq
		}
		return false, false
	case "mocha":
		//Why: In Mocha `-c` is a boolean `--colors` flag, NOT `--config`.
		switch name {
		case "-c", "--colors", "--color", "--no-color", "--bail", "--parallel", "--exit":
			return false, !hasEq
		}
		return false, false
	case "golangci-lint", "staticcheck", "govulncheck":
		switch name {
		case "-v", "--verbose", "--tests", "--fast", "--new", "--color", "--no-color":
			return false, !hasEq
		}
		return false, false
	case "tox":
		//Why: Allow only core tox execution/env flags; omit `--root`, `--workdir`,
		// `-c`/`--conf`, `-o`/`--override`, and optional-arg `-p`/`--parallel`.
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "-r", "--recreate":
			return false, !hasEq
		case "-e", "--env":
			return !hasEq, true
		}
		return false, false
	case "nox":
		//Why: Allow only core nox execution/session flags; omit `-f`/`--noxfile`,
		// `--envdir`, and listing flags (`-l`, `--list`, `--list-sessions`).
		switch name {
		case "-v", "--verbose", "-r", "--stop-on-first-error", "--color", "--no-color":
			return false, !hasEq
		case "-s", "--session", "--sessions":
			return !hasEq, true
		}
		return false, false
	case "pytest":
		//Why: Boolean-only core pytest flags; omit `-k`, `-m`, `--collect-only`,
		// `-p`, `-c`, and `--rootdir`.
		switch name {
		case "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-s", "-x", "--exitfirst",
			"--strict", "--strict-markers", "--strict-config", "--no-header", "--no-summary":
			return false, !hasEq
		}
		return false, false
	case "unittest":
		//Why: In Python unittest `-c` is boolean `--catch`; omit `-k`, `-p`/`--pattern`,
		// and `-s`/`-t` directory overrides.
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "-f", "--failfast", "-c", "--catch", "-b", "--buffer":
			return false, !hasEq
		}
		return false, false
	case "ruff":
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "--no-cache", "--no-fix", "--statistics", "--diff":
			return false, !hasEq
		}
		return false, false
	case "mypy":
		//Why: Reject mypy `-c`/`--command` and config/cache/package redirections.
		switch name {
		case "-v", "--verbose", "--strict", "--show-error-codes", "--pretty", "--no-pretty", "--no-incremental":
			return false, !hasEq
		}
		return false, false
	case "flake8":
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "--statistics", "--count", "--show-source":
			return false, !hasEq
		}
		return false, false
	case "pylint":
		switch name {
		case "-v", "--verbose", "-E", "--errors-only":
			return false, !hasEq
		}
		return false, false
	case "ctest":
		//Why: Require explicit `--no-tests=error` so ctest cannot exit 0 on empty suites.
		if flag == "--no-tests=error" {
			return false, true
		}
		switch name {
		case "-V", "--verbose", "--output-on-failure", "-Q", "--quiet":
			return false, !hasEq
		}
		return false, false
	case "rspec":
		//Why: In RSpec `-c` is `--color`; `--fail-if-no-examples` prevents 0-example passes.
		switch name {
		case "-c", "--fail-fast", "--color", "--no-color", "--fail-if-no-examples":
			return false, !hasEq
		}
		return false, false
	case "phpunit":
		switch name {
		case "--color", "--no-color", "--stop-on-failure":
			return false, !hasEq
		}
		return false, false
	default:
		// Forwarded args after `--` or on `./scripts/test.sh`: boolean-only, never `-v`.
		switch name {
		case "-q", "--quiet", "--verbose", "--run", "--runInBand", "--ci", "--failfast", "--color", "--no-color":
			return false, !hasEq
		}
		return false, false
	}
}

func checkForwardedRunnerArgs(args []string) bool {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			//Why: Constrain forwarded positional operands to safe relative subpaths
			// so `pytest -- /tmp/fake_test.py` cannot execute tests outside the repo.
			if !isSafeRelativeSubpath(a) {
				return false
			}
			continue
		}
		if _, ok := allowedStandaloneRunnerFlag("", a); !ok {
			return false
		}
	}
	return true
}

// isSafeRelativeSubpath accepts only non-empty relative paths that stay within
// the working tree and are not stdin/fd aliases (e.g. `.`, `addons/gut/gut_cmdln.gd`).
func isSafeRelativeSubpath(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" || strings.HasPrefix(v, "-") || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "~") ||
		strings.ContainsAny(v, "*?[\\") || (len(v) >= 2 && v[1] == ':') {
		return false
	}
	//Why: Reject any raw `..` segment before lexical path.Clean so symlinked
	// paths like `addons/gut/link/../gut_cmdln.gd` cannot escape containment.
	for _, seg := range strings.Split(v, "/") {
		if seg == ".." {
			return false
		}
	}
	clean := path.Clean(v)
	if clean == ".." || strings.HasPrefix(clean, "../") || isFdAliasPath(clean) {
		return false
	}
	return true
}

func splitFlagName(flag string) (name string, hasEq bool) {
	if idx := strings.IndexByte(flag, '='); idx > 0 {
		return flag[:idx], true
	}
	return flag, false
}

func isAllASCII(s string, pred func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !pred(s[i]) {
			return false
		}
	}
	return len(s) > 0
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// validateGoTestFlagValue prevents zero-test executions (e.g. `-count=0`)
// from exiting 0 and forging verified `[test]` evidence.
func validateGoTestFlagValue(name, val string) bool {
	if name == "-count" {
		n, err := strconv.Atoi(strings.TrimSpace(val))
		return err == nil && n >= 1
	}
	return true
}
