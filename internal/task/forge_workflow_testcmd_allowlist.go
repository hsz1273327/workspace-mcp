package task

import (
	"strings"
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
		if takesArg {
			if i+1 >= len(args) {
				return false
			}
			i++
		}
	}
	return true
}

func allowedGoTestFlag(flag string) (takesArg, ok bool) {
	name, hasEq := splitFlagName(flag)
	switch name {
	case "-v", "-race", "-short", "-failfast", "-json", "-cover", "-fullpath", "-benchmem", "-x", "-work":
		return false, !hasEq
	case "-run", "-skip", "-count", "-timeout", "-parallel", "-p", "-tags", "-mod",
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
		case "-s", "--silent", "--if-present", "--workspaces", "--recursive", "-r":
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
	switch strings.ToLower(args[i]) {
	case "test", "check", "clippy", "nextest":
		i++
	default:
		return false
	}
	for ; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return checkCargoHarnessArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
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
	return true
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
		if containsAnyToken(a, "test", "check", "verify") {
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
		if isShellEnvAssignment(a) {
			continue
		}
		if containsAnyToken(a, "test", "check", "lint", "verify") {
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
			"-i", "--ignore-errors", "-w", "--print-directory", "--no-print-directory":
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
	for i := start; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return checkForwardedRunnerArgs(args[i+1:])
		}
		if !strings.HasPrefix(a, "-") {
			continue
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

func allowedStandaloneRunnerFlag(cmd, flag string) (takesArg, ok bool) {
	if flag == "--watch=false" {
		return false, true
	}
	name, hasEq := splitFlagName(flag)
	switch name {
	case "-q", "--quiet", "-v", "-vv", "-vvv", "--verbose", "-s", "-x", "--failfast",
		"--run", "--runInBand", "--noEmit", "--strict", "--output-on-failure",
		"--no-cache", "--all", "--ci", "--color", "--no-color", "--strict-markers", "--new-first":
		return false, !hasEq
	case "-k", "-m", "--tb", "--maxfail", "--timeout", "--config", "-c", "-p", "--project",
		"--test-dir", "--output-dir", "-j", "--jobs", "--numprocesses", "-R", "--reporter",
		"--filter", "--pattern", "-t", "--testNamePattern", "--testPathPattern", "--cov", "--cov-report":
		return !hasEq, true
	}
	if cmd == "golangci-lint" && (name == "--tests" || name == "--fast" || name == "--new") {
		return false, !hasEq
	}
	return false, false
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
		if containsAnyToken(a, "--test", "gut", "gdunit") {
			matchedTest = true
		}
		if !strings.HasPrefix(a, "-") {
			continue
		}
		name, hasEq := splitFlagName(a)
		switch {
		case name == "--headless" || name == "--quit" || name == "--test" ||
			name == "-gexit" || name == "--no-window" || name == "--display-driver":
			if name == "--display-driver" && !hasEq {
				if i+1 >= len(args) {
					return false
				}
				i++
			}
		case name == "--path" || name == "-s" || name == "--script" || name == "--quit-after":
			if !hasEq {
				if i+1 >= len(args) {
					return false
				}
				if containsAnyToken(args[i+1], "--test", "gut", "gdunit") {
					matchedTest = true
				}
				i++
			}
		case strings.HasPrefix(name, "-g") || strings.HasPrefix(name, "--add"):
			// GUT / GdUnit runner options
		default:
			return false
		}
	}
	return matchedTest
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
