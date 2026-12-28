package task

import (
	"path"
	"strings"
)

// Why: Minimal per-runner option allowlists fail closed by default instead of
// chasing tool-specific config overrides, directory redirections, or optional-arg
// flags. Multi-directory repos can pass a subdirectory `work_dir` directly.

func matchGoTestArgs(args []string) bool {
	if len(args) == 0 || (args[0] != "test" && args[0] != "vet") {
		return false
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			//Why: Reject `--` so trailing package patterns (`go test -- ./nonexistent/...`)
			// or forwarded test binary flags cannot bypass the root-package allowlist.
			return false
		}
		if !strings.HasPrefix(a, "-") {
			//Why: Allow only repo-root package targets (`.` or `./...`) so
			// non-matching patterns like `go test ./does-not-exist/...` cannot
			// exit 0 with "matched no packages" and forge `[test]` evidence.
			if a != "." && a != "./..." {
				return false
			}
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
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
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
	case "-v", "-race", "-short", "-failfast", "-json", "-cover":
		return false, !hasEq
	//Why: Exclude test-name filtering flags (`-run`, `-skip`, `-fuzz`, `-fuzztime`)
	// because non-matching filters exit 0 with zero tests executed.
	case "-count", "-timeout", "-parallel", "-p", "-tags", "-mod":
		return !hasEq, true
	}
	return false, false
}

func allowedNodePkgMgrFlag(flag string) bool {
	name, hasEq := splitFlagName(flag)
	if hasEq {
		return false
	}
	switch name {
	case "-s", "--silent", "--workspaces", "--recursive", "-r":
		return true
	}
	return false
}

func matchNodePkgMgrArgs(args []string) bool {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if !allowedNodePkgMgrFlag(args[i]) {
			return false
		}
		i++
	}
	if i >= len(args) {
		return false
	}
	switch strings.ToLower(args[i]) {
	case "test", "check", "lint", "typecheck", "verify":
		i++
	case "run":
		i++
		if i >= len(args) || strings.HasPrefix(args[i], "-") {
			return false
		}
		//Why: Tokenize script names on delimiter boundaries and reject lifecycle/fix/
		// compile tokens so `npm run pretest`, `test-compile`, `lint:fix`, and `contest`
		// cannot forge `[test]` evidence.
		if !isAllowedMakeTarget(args[i]) {
			return false
		}
		i++
	default:
		return false
	}
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return checkForwardedRunnerArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
			if !isSafeRelativeSubpath(a) {
				return false
			}
			continue
		}
		if !allowedNodePkgMgrFlag(a) {
			return false
		}
	}
	return true
}

func allowedCargoGlobalFlag(flag string) bool {
	name, hasEq := splitFlagName(flag)
	if hasEq {
		return false
	}
	switch name {
	case "-q", "--quiet", "-v", "-vv", "--verbose", "--locked", "--frozen", "--offline":
		return true
	}
	return false
}

func matchCargoArgs(args []string) bool {
	i := 0
	if i < len(args) && strings.HasPrefix(args[i], "+") && len(args[i]) > 1 {
		i++
	}
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		if !allowedCargoGlobalFlag(args[i]) {
			return false
		}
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
				continue
			}
			//Why: Reject positional Cargo test-name filters (e.g. `cargo test DoesNotExist`)
			// because non-matching filters exit 0 with zero tests executed.
			return false
		}
		name, hasEq := splitFlagName(a)
		switch name {
		//Why: Exclude subset selectors (`--doc`, `--lib`, `--bins`, `--tests`, `-p`/`--package`,
		// `-F`/`--features`, `--no-default-features`) that can exit 0 with zero tests executed.
		case "--all", "--workspace", "--all-targets", "--all-features",
			"--release", "--locked", "--frozen", "--offline",
			"-q", "--quiet", "-v", "--verbose", "--nocapture":
			if hasEq {
				return false
			}
		case "--target", "-j", "--jobs", "--profile":
			if !hasEq {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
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
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			//Why: Reject positional libtest filters after `--` (e.g. `cargo test -- DoesNotExist`).
			return false
		}
		name, hasEq := splitFlagName(a)
		if hasEq {
			return false
		}
		//Why: Exclude `--exact` and `--ignored` because they can exit 0 with zero tests executed.
		switch name {
		case "--nocapture", "--include-ignored", "--show-output", "--quiet", "-q":
		default:
			return false
		}
	}
	return true
}

func matchJVMBuildArgs(cmd string, args []string) bool {
	isGradle := cmd == "gradle" || cmd == "gradlew"
	matchedGoal := false
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if !allowedJVMFlag(isGradle, a) {
				return false
			}
			continue
		}
		if !isAllowedJVMTestGoal(isGradle, a) {
			//Why: Fail closed on any disallowed goal (e.g. `mvn test deploy`,
			// `gradle test clean`) so mutating targets cannot piggyback on `test`.
			return false
		}
		matchedGoal = true
	}
	return matchedGoal
}

func allowedJVMFlag(isGradle bool, flag string) bool {
	name, hasEq := splitFlagName(flag)
	if hasEq {
		return false
	}
	if isGradle {
		switch name {
		case "--no-daemon", "--info", "--debug", "--stacktrace", "--rerun-tasks",
			"--continue", "--offline", "-q", "--quiet":
			return true
		}
		return false
	}
	switch name {
	case "-B", "--batch-mode", "-q", "--quiet", "-e", "--errors", "-X", "--debug",
		"-o", "--offline", "-U", "--update-snapshots":
		return true
	}
	return false
}

func matchMakeLikeArgs(cmd string, args []string) bool {
	matchedTarget := false
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			if !allowedMakeLikeFlag(cmd, a) {
				return false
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
		if !isAllowedMakeTarget(a) {
			//Why: Fail closed on any disallowed target (e.g. `make lint-fix test`)
			// so mutating/helper targets cannot piggyback on an allowed test target.
			return false
		}
		matchedTarget = true
	}
	return matchedTarget
}

func allowedMakeLikeFlag(cmd, flag string) bool {
	name, hasEq := splitFlagName(flag)
	if hasEq {
		return false
	}
	//Why: Boolean-only flags for make/just/task; omit `-f`/`--makefile`, `-C`/`--directory`,
	// and optional-arg `-j`/`--jobs` to eliminate config-file and flag-arity bypasses.
	switch cmd {
	case "make":
		switch name {
		case "-s", "--silent", "--quiet", "-k", "--keep-going", "-B", "--always-make",
			"-w", "--print-directory", "--no-print-directory":
			return true
		}
	case "just":
		switch name {
		case "-q", "--quiet", "--verbose":
			return true
		}
	case "task":
		switch name {
		case "-s", "--silent", "-p", "--parallel", "--yes":
			return true
		}
	}
	return false
}

func matchSimpleSubcommandTestArgs(cmd string, args []string) bool {
	if len(args) == 0 || strings.ToLower(args[0]) != "test" {
		return false
	}
	for i := 1; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			if !isSafeRelativeSubpath(a) {
				return false
			}
			continue
		}
		name, hasEq := splitFlagName(a)
		if hasEq {
			return false
		}
		switch name {
		case "-v", "--verbose", "-q", "--quiet", "--no-build", "--no-restore", "--parallel", "--coverage":
		default:
			if cmd == "mix" && name == "--trace" {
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
			//Why: Omit stdlib `unittest` because it exits 0 on "Ran 0 tests" with no fail-on-empty flag.
			case "pytest", "tox", "nox", "ruff", "mypy", "flake8", "pylint":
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
	vitestSubcmdChecked := cmd != "vitest"
	requireNoTestsFlag := cmd == "ctest" || cmd == "rspec"
	seenNoTestsFlag := !requireNoTestsFlag
	for i := start; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if !toxSubcmdChecked || !seenNoTestsFlag {
				return false
			}
			return checkForwardedRunnerArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
			if !toxSubcmdChecked {
				switch strings.ToLower(a) {
				case "run", "r", "run-parallel", "p":
					toxSubcmdChecked = true
				default:
					return false
				}
			}
			if !vitestSubcmdChecked {
				vitestSubcmdChecked = true
				switch strings.ToLower(a) {
				case "list", "bench", "watch", "dev", "related", "init", "help":
					return false
				}
			}
			if !isSafeRelativeSubpath(a) {
				return false
			}
			continue
		}
		takesArg, ok := allowedStandaloneRunnerFlag(cmd, a)
		if !ok {
			return false
		}
		if (cmd == "ctest" && a == "--no-tests=error") || (cmd == "rspec" && a == "--fail-if-no-examples") {
			seenNoTestsFlag = true
		}
		if takesArg {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return false
			}
			i++
		}
	}
	return seenNoTestsFlag
}

func matchGodotTestArgs(args []string) bool {
	matchedTest := false
	seenScript := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			if !isSafeRelativeSubpath(a) {
				return false
			}
			continue
		}
		name, hasEq := splitFlagName(a)
		switch name {
		case "--headless", "--quit", "-gexit", "--no-window":
			if hasEq {
				return false
			}
		case "--path":
			val := ""
			if hasEq {
				val = a[len(name)+1:]
			} else {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
					return false
				}
				val = args[i+1]
				i++
			}
			if !isSafeRelativeSubpath(val) {
				return false
			}
		case "-s", "--script":
			if seenScript {
				//Why: Reject duplicate `-s`/`--script` flags because Godot's last
				// script argument overrides earlier ones.
				return false
			}
			seenScript = true
			val := ""
			if hasEq {
				val = a[len(name)+1:]
			} else {
				if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
					return false
				}
				val = args[i+1]
				i++
			}
			if !isSafeRelativeSubpath(val) || !isAllowedGodotTestScript(val) {
				return false
			}
			matchedTest = true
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
	//Why: Reject path-like or file-extension targets (e.g. `make internal/task/foo_test.go`)
	// because GNU Make treats existing files without recipes as up-to-date and exits 0.
	if strings.ContainsAny(target, "/.~") {
		return false
	}
	parts := strings.FieldsFunc(strings.ToLower(target), func(r rune) bool {
		return r == '-' || r == '_' || r == ':'
	})
	matched := false
	for _, p := range parts {
		switch p {
		case "compile", "build", "clean", "deps", "gen", "generate", "fmt", "format", "fix", "watch", "pre", "post":
			return false
		case "test", "tests", "check", "lint", "typecheck", "verify":
			matched = true
		}
	}
	return matched
}

// isAllowedGodotTestScript restricts Godot `-s`/`--script` test evidence to known
// GUT or GdUnit runner entrypoints instead of arbitrary substring matches like `notgut.gd`.
func isAllowedGodotTestScript(val string) bool {
	//Why: Compare case-sensitively against exact canonical GUT/GdUnit paths so
	// case variants (e.g. `addons/gut/GUT_CMDLN.GD`) cannot resolve to a distinct
	// file on case-sensitive Linux filesystems.
	switch path.Clean(val) {
	case "addons/gut/gut_cmdln.gd",
		"addons/gdUnit3/bin/GdUnitCmdTool.gd",
		"addons/gdUnit4/bin/GdUnitCmdTool.gd":
		return true
	}
	return false
}
