package task

import (
	"strconv"
	"strings"
	"unicode"
)

// Why: Strict per-runner option allowlists replace blocklist dry-run/help/version
// matching so non-executing flags (e.g. `make -rn/-q/-t`, `go test -c/-list`,
// `cargo test --no-run`, `pytest --collect-only`, `mvn --version`, `env --help`)
// fail closed by default instead of chasing an endless blocklist.

func matchGoTestArgs(args []string) bool {
	if len(args) == 0 || (args[0] != "test" && args[0] != "vet") {
		return false
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		takesArg, ok := allowedGoTestFlag(a)
		if !ok {
			return false
		}
		name, hasEq := splitFlagName(a)
		val := ""
		if hasEq {
			val = a[len(name)+1:]
		} else if takesArg {
			if i+1 >= len(args) {
				return false
			}
			val = args[i+1]
			i++
		}
		if !validateGoTestFlagValue(name, val) {
			return false
		}
	}
	return true
}

func allowedGoTestFlag(flag string) (takesArg, ok bool) {
	name, hasEq := splitFlagName(flag)
	switch name {
	case "-v", "-race", "-short", "-failfast", "-json", "-cover", "-fullpath", "-benchmem", "-x", "-work":
		return false, !hasEq
	case "-run", "-count", "-timeout", "-parallel", "-p", "-tags", "-mod",
		"-coverprofile", "-covermode", "-coverpkg", "-bench", "-benchtime",
		"-vet", "-gcflags", "-ldflags", "-cpu", "-fuzz", "-fuzztime", "-C":
		return !hasEq, true
	}
	return false, false
}

func matchNodePkgMgrArgs(args []string) bool {
	if len(args) == 0 {
		return false
	}
	startIdx := 1
	switch strings.ToLower(args[0]) {
	case "test", "check", "lint", "typecheck", "verify":
		// valid direct script subcommand
	case "run":
		if len(args) < 2 || strings.HasPrefix(args[1], "-") {
			return false
		}
		if !containsAnyToken(args[1], "test", "check", "lint", "typecheck", "verify") {
			return false
		}
		startIdx = 2
	default:
		return false
	}
	for i := startIdx; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return checkForwardedRunnerArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, hasEq := splitFlagName(a)
		switch name {
		case "-s", "--silent", "--workspaces", "--recursive", "-r":
			if hasEq {
				return false
			}
		case "-w", "--workspace", "-F", "--filter", "--prefix", "--cwd", "--dir", "-C":
			if !hasEq {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
		default:
			return false
		}
	}
	return true
}

func matchCargoArgs(args []string) bool {
	i := 0
	if i < len(args) && strings.HasPrefix(args[i], "+") && len(args[i]) > 1 {
		i++
	}
	if i >= len(args) {
		return false
	}
	sub := strings.ToLower(args[i])
	switch sub {
	case "test", "check", "clippy", "nextest":
		i++
	default:
		return false
	}
	needNextestRun := sub == "nextest"
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if needNextestRun {
				return false
			}
			return checkCargoHarnessArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
			if needNextestRun {
				//Why: `cargo nextest list` / `show-config` exits 0 without executing tests;
				// require the explicit `run` subcommand before accepting nextest.
				if strings.ToLower(a) != "run" {
					return false
				}
				needNextestRun = false
			}
			continue
		}
		name, hasEq := splitFlagName(a)
		switch name {
		case "--all", "--workspace", "--all-targets", "--all-features", "--no-default-features",
			"--lib", "--bins", "--tests", "--doc", "--release", "--locked", "--frozen", "--offline",
			"-q", "--quiet", "-v", "--verbose", "--nocapture":
			if hasEq {
				return false
			}
		case "-p", "--package", "-F", "--features", "--target", "--manifest-path",
			"-j", "--jobs", "--test", "--bin", "--profile", "--color":
			if !hasEq {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
		default:
			return false
		}
	}
	return !needNextestRun
}

func checkCargoHarnessArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, hasEq := splitFlagName(a)
		switch name {
		case "--nocapture", "--exact", "--ignored", "--include-ignored", "--show-output", "--quiet", "-q":
			if hasEq {
				return false
			}
		case "--test-threads", "--color", "--format":
			if !hasEq {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
		default:
			return false
		}
	}
	return true
}

func matchJVMBuildArgs(cmd string, args []string) bool {
	isGradle := cmd == "gradle" || cmd == "gradlew"
	matchedGoal := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			takesArg, ok := allowedJVMFlag(isGradle, a)
			if !ok {
				return false
			}
			if takesArg {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
			continue
		}
		if isAllowedJVMTestGoal(isGradle, a) {
			matchedGoal = true
		}
	}
	return matchedGoal
}

func allowedJVMFlag(isGradle bool, flag string) (takesArg, ok bool) {
	name, hasEq := splitFlagName(flag)
	if isGradle {
		switch name {
		case "--no-daemon", "--info", "--debug", "--stacktrace", "--rerun-tasks",
			"--continue", "--offline", "-q", "--quiet", "-i", "-s":
			return false, !hasEq
		case "-p", "--project-dir", "--tests", "--max-workers":
			return !hasEq, true
		}
		return false, false
	}
	switch name {
	case "-B", "--batch-mode", "-q", "--quiet", "-e", "--errors", "-X", "--debug",
		"-o", "--offline", "-U", "--update-snapshots", "-am", "--also-make", "-amd", "--also-make-dependents":
		return false, !hasEq
	case "-pl", "--projects", "-P", "--activate-profiles", "-f", "--file", "-T", "--threads":
		return !hasEq, true
	}
	return false, false
}

func matchMakeLikeArgs(cmd string, args []string) bool {
	matchedTarget := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			takesArg, ok := allowedMakeLikeFlag(cmd, a)
			if !ok {
				return false
			}
			if takesArg {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
			continue
		}
		if strings.Contains(a, "=") {
			//Why: GNU Make accepts `:=`, `::=`, `+=`, `?=`, `!=` and whitespace around
			// operators (e.g. `SHELL:=/bin/true`, `MAKEFLAGS+=-i`). Reject every token
			// containing `=` unless it is a plain allowlisted `NAME=val` assignment.
			if !isShellEnvAssignment(a) || !isAllowedTestEnvAssignment(a) {
				return false
			}
			continue
		}
		if isAllowedMakeTarget(a) {
			matchedTarget = true
		}
	}
	return matchedTarget
}

func allowedMakeLikeFlag(cmd, flag string) (takesArg, ok bool) {
	name, hasEq := splitFlagName(flag)
	switch cmd {
	case "make":
		switch name {
		case "-s", "--silent", "--quiet", "-k", "--keep-going", "-B", "--always-make",
			"-w", "--print-directory", "--no-print-directory":
			return false, !hasEq
		case "-C", "--directory", "-f", "--file", "--makefile", "-j", "--jobs":
			return !hasEq, true
		}
		// Allow attached numeric concurrency form `-j4` without opening arbitrary short bundles.
		if strings.HasPrefix(flag, "-j") && len(flag) > 2 && isAllASCII(flag[2:], isASCIIDigit) {
			return false, true
		}
	case "just":
		switch name {
		case "-q", "--quiet", "--verbose", "--unsorted":
			return false, !hasEq
		case "-f", "--justfile", "-d", "--working-directory":
			return !hasEq, true
		}
	case "task":
		switch name {
		case "-s", "--silent", "-f", "--force", "-p", "--parallel", "--yes":
			return false, !hasEq
		case "-t", "--taskfile", "-d", "--dir", "-C", "--concurrency":
			return !hasEq, true
		}
	}
	return false, false
}

func matchSimpleSubcommandTestArgs(cmd string, args []string) bool {
	if len(args) == 0 || strings.ToLower(args[0]) != "test" {
		return false
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, hasEq := splitFlagName(a)
		switch name {
		case "-v", "--verbose", "-q", "--quiet", "--no-build", "--no-restore", "--parallel", "--coverage":
			if hasEq {
				return false
			}
		case "--filter", "--configuration", "-c", "--verbosity", "--reporter", "-r", "--name", "--concurrency", "-j":
			if !hasEq {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
		default:
			if cmd == "mix" && name == "--trace" && !hasEq {
				continue
			}
			return false
		}
	}
	return true
}

func matchPythonTestArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-m" {
			if i+1 >= len(args) {
				return false
			}
			mod := strings.ToLower(args[i+1])
			switch mod {
			case "pytest", "unittest", "tox", "nox", "ruff", "mypy", "flake8", "pylint":
				return matchStandaloneRunnerArgs(mod, args[i+2:])
			}
			return false
		}
		// Only allow safe Python interpreter flags before `-m` (rejects `-c`, `-V`, `--version`, `-h`).
		switch a {
		case "-u", "-B", "-E", "-s", "-S", "-O", "-OO":
			continue
		default:
			return false
		}
	}
	return false
}

func matchStandaloneRunnerArgs(cmd string, args []string) bool {
	start := 0
	switch cmd {
	case "golangci-lint", "cypress":
		if len(args) == 0 || strings.ToLower(args[0]) != "run" {
			return false
		}
		start = 1
	case "ruff":
		if len(args) == 0 || strings.ToLower(args[0]) != "check" {
			return false
		}
		start = 1
	case "playwright":
		if len(args) == 0 || strings.ToLower(args[0]) != "test" {
			return false
		}
		start = 1
	}
	toxSubcmdChecked := cmd != "tox"
	for i := start; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			//Why: For argparse-based `tox`, `--` before a subcommand terminates option
			// parsing while still selecting the next positional as a subcommand (e.g.
			// `tox -- list`). Reject `--` until an executing tox subcommand is seen.
			if !toxSubcmdChecked {
				return false
			}
			return checkForwardedRunnerArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
			if !toxSubcmdChecked {
				//Why: Inspect the first positional token AFTER any leading global options
				// (e.g. `tox -q list`, `tox -c tox.ini config`) so non-executing tox
				// subcommands cannot bypass the allowlist.
				switch strings.ToLower(a) {
				case "run", "r", "run-parallel", "p":
					toxSubcmdChecked = true
				default:
					return false
				}
			}
			continue
		}
		if cmd == "tox" {
			if strings.HasPrefix(a, "-p") && len(a) > 2 && a[2] != '=' {
				//Why: Python argparse accepts attached short-option values like `-p2` or
				// `-pauto`; validate the attached suffix directly without consuming args[i+1].
				if !isToxParallelValue(a[2:]) {
					return false
				}
				continue
			}
			name, hasEq := splitFlagName(a)
			if name == "-p" || name == "--parallel" {
				//Why: tox `-p`/`--parallel` uses argparse `nargs='?'`, which greedily
				// consumes ANY following non-option token as its value (so `tox -p run list`
				// parses `run` as `--parallel=run` and `list` as the subcommand). Always
				// consume a following non-option token and fail closed unless it is a valid
				// parallel value; only treat `-p`/`--parallel` as no-value at EOF or before
				// another `-`-prefixed option.
				if hasEq {
					if !isToxParallelValue(a[len(name)+1:]) {
						return false
					}
				} else if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					if !isToxParallelValue(args[i+1]) {
						return false
					}
					i++
				}
				continue
			}
		}
		takesArg, ok := allowedStandaloneRunnerFlag(cmd, a)
		if !ok {
			return false
		}
		if takesArg {
			if i+1 >= len(args) {
				return false
			}
			i++
		}
	}
	return true
}

// allowedStandaloneRunnerFlag uses per-runner allowlists because short flags differ
// across ecosystems (e.g. `tsc -v` / `jest -v` / `vitest -v` print version and exit 0,
// whereas `pytest -v` / `ruff -v` enable verbose output).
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
	case "vitest", "jest", "mocha", "playwright", "cypress":
		switch name {
		case "--run", "--runInBand", "--ci", "--no-cache", "--silent", "--verbose", "--color", "--no-color", "--bail":
			return false, !hasEq
		case "-c", "--config", "-p", "--project", "--reporter", "--testNamePattern", "--testPathPattern", "--timeout", "-j", "--jobs", "--workers":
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
		case "-f", "--noxfile", "-s", "--session", "--sessions", "-e", "-k", "--keywords",
			"-t", "--tags", "-p", "--python", "--extra-python", "--force-python", "--envdir":
			return !hasEq, true
		}
		return false, false
	case "pytest", "unittest", "ruff", "mypy", "flake8", "pylint":
		switch name {
		case "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-s", "-x", "--failfast",
			"--strict", "--strict-markers", "--new-first", "--no-cache", "--color", "--no-color":
			return false, !hasEq
		case "-k", "-m", "--tb", "--maxfail", "--timeout", "--config", "-c", "-j", "--jobs",
			"--numprocesses", "--cov", "--cov-report", "-p":
			return !hasEq, true
		}
		return false, false
	case "ctest":
		switch name {
		case "-V", "--verbose", "--output-on-failure", "-Q", "--quiet", "--rerun-failed":
			return false, !hasEq
		case "-C", "--build-config", "-R", "--tests-regex", "-E", "--exclude-regex", "-j", "--parallel", "--test-dir", "--timeout":
			return !hasEq, true
		}
		return false, false
	case "rspec", "phpunit":
		switch name {
		case "--fail-fast", "--color", "--no-color", "--stop-on-failure":
			return false, !hasEq
		case "-c", "--configuration", "--filter", "--format", "--testsuite":
			return !hasEq, true
		}
		return false, false
	default:
		// Forwarded args after `--` or on `./scripts/test.sh`: never allow ambiguous `-v`.
		switch name {
		case "-q", "--quiet", "--verbose", "--run", "--runInBand", "--ci", "--failfast", "--color", "--no-color":
			return false, !hasEq
		case "-k", "-m", "--filter", "--pattern", "--timeout", "--reporter", "-j", "--jobs":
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
			if i+1 >= len(args) {
				return false
			}
			i++
		}
	}
	return true
}

func matchGodotTestArgs(args []string) bool {
	matchedTest := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, hasEq := splitFlagName(a)
		switch {
		case name == "--test":
			if hasEq {
				return false
			}
			matchedTest = true
		case name == "--headless" || name == "--quit" || name == "-gexit" || name == "--no-window":
			if hasEq {
				return false
			}
		case name == "--display-driver" || name == "--path" || name == "--quit-after":
			if !hasEq {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
		case name == "-s" || name == "--script":
			val := ""
			if hasEq {
				val = a[len(name)+1:]
			} else {
				if i+1 >= len(args) {
					return false
				}
				val = args[i+1]
				i++
			}
			if containsAnyToken(val, "gut", "gdunit") {
				matchedTest = true
			}
		case strings.HasPrefix(name, "-g") || strings.HasPrefix(name, "--add"):
			// GUT / GdUnit runner options (only valid alongside an explicit test script/--test).
		default:
			return false
		}
	}
	return matchedTest
}

func isAllowedJVMTestGoal(isGradle bool, goal string) bool {
	g := strings.ToLower(strings.TrimSpace(goal))
	if isGradle {
		if idx := strings.LastIndexByte(g, ':'); idx >= 0 {
			g = g[idx+1:]
		}
	}
	switch g {
	case "test", "check", "verify", "integration-test", "integrationtest":
		return true
	}
	return false
}

func isAllowedMakeTarget(target string) bool {
	parts := strings.FieldsFunc(strings.ToLower(target), func(r rune) bool {
		return r == '-' || r == '_' || r == ':' || r == '.' || r == '/'
	})
	matched := false
	for _, p := range parts {
		switch p {
		case "compile", "build", "clean", "deps", "gen", "generate", "fmt", "format":
			return false
		case "test", "tests", "check", "lint", "verify":
			matched = true
		}
	}
	return matched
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

// validateGoTestFlagValue prevents zero-test executions (e.g. `-run=^$`, `-count=0`)
// from exiting 0 and forging verified `[test]` evidence.
func validateGoTestFlagValue(name, val string) bool {
	switch name {
	case "-count":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		return err == nil && n >= 1
	case "-run":
		//Why: Restrict `-run` to clean Go test-name selector shapes (raw, untrimmed;
		// `|`-separated branches of `[A-Za-z0-9_/.]` with optional outer `^`/`$`) so
		// unsatisfiable regexes (`a$b`), escapes (`^\d+$`), leading/trailing spaces
		// (` Test`), and flag-shaped values (`-v`) cannot run zero tests and exit 0.
		return isAllowedGoTestRunPattern(val)
	}
	return true
}

func isAllowedGoTestRunPattern(raw string) bool {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.HasPrefix(raw, "-") {
		return false
	}
	branches := strings.Split(raw, "|")
	for _, br := range branches {
		if br == "" {
			return false
		}
		body := strings.TrimPrefix(br, "^")
		body = strings.TrimSuffix(body, "$")
		if body == "" {
			return false
		}
		hasAlnum := false
		for _, r := range body {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				hasAlnum = true
				continue
			}
			if r == '_' || r == '/' || r == '.' {
				continue
			}
			return false
		}
		if !hasAlnum {
			return false
		}
	}
	return true
}

func isToxParallelValue(v string) bool {
	switch strings.ToLower(v) {
	case "auto", "all":
		return true
	}
	n, err := strconv.Atoi(v)
	return err == nil && n >= 1
}
