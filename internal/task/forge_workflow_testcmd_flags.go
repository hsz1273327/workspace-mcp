package task

import (
	"path"
	"strconv"
	"strings"
)

// allowedStandaloneRunnerFlag uses per-runner allowlists because short flags differ
// across ecosystems (e.g. `tsc -v` / `jest -v` / `vitest -v` print version and exit 0,
// `mypy -c` runs inline code, `unittest -c` is boolean `--catch`, whereas `pytest -v` /
// `ruff -v` enable verbose output).
func allowedStandaloneRunnerFlag(cmd, flag string) (takesArg, ok bool) {
	if flag == "--watch=false" {
		return false, true
	}
	name, hasEq := splitFlagName(flag)
	switch cmd {
	case "tsc":
		switch name {
		case "--noEmit", "--strict", "--pretty", "--incremental", "--composite", "--skipLibCheck":
			return false, !hasEq
		case "-p", "--project":
			return !hasEq, true
		}
		return false, false
	case "vitest", "jest", "playwright", "cypress":
		switch name {
		case "--run", "--runInBand", "--ci", "--no-cache", "--silent", "--verbose", "--color", "--no-color", "--bail":
			return false, !hasEq
		case "-c", "--config", "-p", "--project", "--reporter", "--timeout", "-j", "--jobs", "--workers":
			return !hasEq, true
		}
		return false, false
	case "mocha":
		//Why: In Mocha `-c` is a boolean `--colors` flag, NOT `--config`; treating it
		// as taking an argument would swallow a following `--grep` filter flag.
		switch name {
		case "-c", "--colors", "--color", "--no-color", "--bail", "--parallel", "--exit":
			return false, !hasEq
		case "--config", "--reporter", "--timeout", "-j", "--jobs":
			return !hasEq, true
		}
		return false, false
	case "golangci-lint", "staticcheck", "govulncheck":
		switch name {
		case "-v", "--verbose", "--tests", "--fast", "--new", "--color", "--no-color":
			return false, !hasEq
		case "-c", "--config", "--timeout", "-j", "--concurrency", "--tags":
			return !hasEq, true
		}
		return false, false
	case "tox":
		//Why: Give tox its own option table with explicit arity so legitimate runs
		// (`tox -e py311`, `tox --root . -f ci -e py311`) pass while non-executing
		// flags (`--notest`, `--listenvs`, `--showconfig`, `--version`) stay rejected.
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "-r", "--recreate",
			"--skip-missing-interpreters", "--develop":
			return false, !hasEq
		case "-e", "--env", "-f", "--factor", "-c", "--conf", "--root", "--workdir",
			"-o", "--override", "--result-json", "--discover", "--colored":
			return !hasEq, true
		}
		return false, false
	case "nox":
		//Why: Give nox its own option table so `nox -f noxfile.py -s tests` passes
		// while listing/info flags (`-l`, `--list`, `--list-sessions`, `--version`) stay rejected.
		switch name {
		case "-v", "--verbose", "-r", "--reuse-existing-virtualenvs",
			"--no-reuse-existing-virtualenvs", "--stop-on-first-error",
			"--error-on-missing-interpreters", "--color", "--no-color":
			return false, !hasEq
		case "-f", "--noxfile", "-s", "--session", "--sessions", "-e",
			"-p", "--python", "--extra-python", "--force-python", "--envdir":
			return !hasEq, true
		}
		return false, false
	case "pytest":
		//Why: Separate Python runners into per-tool tables because `-c`/`-s`/`-p`
		// have conflicting meanings and arities across pytest/unittest/mypy/ruff/flake8/pylint.
		// Exclude `-k`, `-m`, `--collect-only`, and `-p` (plugin disable/load).
		switch name {
		case "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-s", "-x", "--exitfirst",
			"--strict", "--strict-markers", "--strict-config", "--new-first", "--nf",
			"--no-header", "--no-summary":
			return false, !hasEq
		case "--tb", "--maxfail", "--timeout", "-c", "--rootdir", "-n", "--numprocesses",
			"--cov", "--cov-report", "--junitxml", "--color":
			return !hasEq, true
		}
		return false, false
	case "unittest":
		//Why: In Python unittest `-c` is boolean `--catch`, NOT a config path;
		// exclude `-k` and `-p`/`--pattern` which can exit 0 with zero tests run.
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "-f", "--failfast", "-c", "--catch",
			"-b", "--buffer", "--locals":
			return false, !hasEq
		case "-s", "--start-directory", "-t", "--top-level-directory":
			return !hasEq, true
		}
		return false, false
	case "ruff":
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "--no-cache", "--no-fix",
			"--statistics", "--diff":
			return false, !hasEq
		case "--config", "--output-format", "--target-version":
			return !hasEq, true
		}
		return false, false
	case "mypy":
		//Why: Reject mypy `-c`/`--command` because it typechecks an inline string
		// (e.g. `mypy -c 'pass'`) and exits 0 without checking the repository.
		switch name {
		case "-v", "--verbose", "--strict", "--no-error-summary", "--show-error-codes",
			"--pretty", "--no-pretty", "--color-output", "--no-color-output",
			"--no-incremental", "--check-untyped-defs", "--disallow-untyped-defs",
			"--warn-unused-ignores", "--warn-redundant-casts",
			"--namespace-packages", "--explicit-package-bases":
			return false, !hasEq
		case "--config-file", "--python-version", "--cache-dir", "-p", "--package":
			return !hasEq, true
		}
		return false, false
	case "flake8":
		switch name {
		case "-q", "--quiet", "-v", "--verbose", "--statistics", "--count",
			"--show-source", "--benchmark":
			return false, !hasEq
		case "--config", "--max-line-length", "--format", "-j", "--jobs", "--color":
			return !hasEq, true
		}
		return false, false
	case "pylint":
		switch name {
		case "-v", "--verbose", "-E", "--errors-only":
			return false, !hasEq
		case "--rcfile", "-j", "--jobs", "--output-format", "--max-line-length",
			"--reports", "--score":
			return !hasEq, true
		}
		return false, false
	case "ctest":
		//Why: Optional-arg `-j`/`--parallel` is handled explicitly in matchStandaloneRunnerArgs.
		switch name {
		case "-V", "--verbose", "--output-on-failure", "-Q", "--quiet":
			return false, !hasEq
		case "-C", "--build-config", "--test-dir", "--timeout":
			return !hasEq, true
		}
		return false, false
	case "rspec":
		//Why: In RSpec `-c` is a boolean `--color` flag; treating it as taking an
		// argument would swallow a following `--example` filter flag.
		switch name {
		case "-c", "--fail-fast", "--color", "--no-color":
			return false, !hasEq
		case "--format":
			return !hasEq, true
		}
		return false, false
	case "phpunit":
		switch name {
		case "--color", "--no-color", "--stop-on-failure":
			return false, !hasEq
		case "-c", "--configuration", "--testsuite":
			return !hasEq, true
		}
		return false, false
	default:
		// Forwarded args after `--` or on `./scripts/test.sh`: never allow ambiguous `-v`.
		switch name {
		case "-q", "--quiet", "--verbose", "--run", "--runInBand", "--ci", "--failfast", "--color", "--no-color":
			return false, !hasEq
		case "--timeout", "--reporter", "-j", "--jobs":
			return !hasEq, true
		}
		return false, false
	}
}

func checkForwardedRunnerArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		takesArg, ok := allowedStandaloneRunnerFlag("", a)
		if !ok {
			return false
		}
		if takesArg {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return false
			}
			i++
		}
	}
	return true
}

func isMakeLikeConfigFlag(cmd, name string) bool {
	switch cmd {
	case "make":
		return name == "-f" || name == "--file" || name == "--makefile"
	case "just":
		return name == "-f" || name == "--justfile"
	case "task":
		return name == "-t" || name == "--taskfile"
	}
	return false
}

func isStandaloneConfigPathFlag(cmd, name string) bool {
	switch name {
	case "--config", "--conf", "--config-file", "--noxfile", "--configuration", "--rcfile":
		return true
	case "-c":
		switch cmd {
		case "vitest", "jest", "playwright", "cypress", "golangci-lint", "staticcheck", "govulncheck", "tox", "pytest", "phpunit":
			return true
		}
	case "-f":
		return cmd == "nox"
	case "-p", "--project":
		return cmd == "tsc"
	}
	return false
}

// isForbiddenConfigPathArg rejects `-` and fd-alias paths (`/dev/stdin`, `/dev/fd/*`,
// `/proc/.../fd/*`) so runners cannot read inline fake Makefiles or configs from stdin.
func isForbiddenConfigPathArg(val string) bool {
	v := strings.TrimSpace(val)
	return v == "" || v == "-" || isFdAliasPath(path.Clean(v))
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

func isPositiveASCIIDigits(s string) bool {
	if !isAllASCII(s, isASCIIDigit) {
		return false
	}
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1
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

func isToxParallelValue(v string) bool {
	switch strings.ToLower(v) {
	case "auto", "all":
		return true
	}
	return isPositiveASCIIDigits(v)
}
