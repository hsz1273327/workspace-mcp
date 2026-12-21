package task

import (
	"path"
	"strings"
)

const maxTestCmdDepth = 4

// isRecognizedTestCommandDepth tokenizes a shell script into simple commands and
// checks whether at least one executed command (not a comment or argument to echo/printf)
// invokes a recognized test, lint, vet, or verification runner.
func isRecognizedTestCommandDepth(command string, depth int) bool {
	if depth > maxTestCmdDepth {
		return false
	}
	//Why: Parse shell command boundaries and arguments rather than matching an
	// unanchored regex so `echo go test`, `printf pytest`, or `true; # pytest`
	// cannot forge control-plane `[test]` checkpoint evidence.
	for _, argv := range splitShellSimpleCommands(command) {
		if matchRecognizedTestArgv(argv, depth) {
			return true
		}
	}
	return false
}

func matchRecognizedTestArgv(rawArgv []string, depth int) bool {
	argv := stripCommandPrefixesForTestCheck(rawArgv)
	if len(argv) == 0 {
		return false
	}
	cmdRaw := argv[0]
	cmd := strings.ToLower(path.Base(cmdRaw))
	args := argv[1:]

	switch cmd {
	case "bash", "sh", "zsh", "dash", "ksh":
		if subcmd, ok := extractShellDashCScript(args); ok {
			return isRecognizedTestCommandDepth(subcmd, depth+1)
		}
		return false
	case "golangci-lint", "staticcheck", "govulncheck",
		"vitest", "jest", "mocha", "playwright", "cypress", "tsc",
		"pytest", "tox", "nox", "ruff", "mypy", "flake8", "pylint",
		"ctest", "rspec", "phpunit":
		return true
	case "go":
		sub := firstNonFlagArg(args)
		return sub == "test" || sub == "vet"
	case "npm", "pnpm", "yarn", "bun":
		sub := firstNonFlagArg(args)
		switch sub {
		case "test", "check", "lint", "typecheck", "verify":
			return true
		case "run":
			script := nthNonFlagArg(args, 2)
			return containsAnyToken(script, "test", "check", "lint", "typecheck", "verify")
		}
		return false
	case "cargo":
		for _, a := range args {
			if strings.HasPrefix(a, "+") || strings.HasPrefix(a, "-") {
				continue
			}
			la := strings.ToLower(a)
			return la == "test" || la == "check" || la == "clippy" || la == "nextest"
		}
		return false
	case "mvn", "mvnw", "gradle", "gradlew":
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if containsAnyToken(a, "test", "check", "verify") {
				return true
			}
		}
		return false
	case "make", "just", "task":
		//Why: Reject dry-run invocations (`make -n test`, `just --dry-run test`) so
		// non-executing previews cannot satisfy `[test]` checkpoint gates.
		for _, a := range args {
			if a == "-n" || a == "--dry-run" || a == "--just-print" || a == "--recon" {
				return false
			}
		}
		for _, a := range args {
			if strings.HasPrefix(a, "-") || isShellEnvAssignment(a) {
				continue
			}
			if containsAnyToken(a, "test", "check", "lint", "verify") {
				return true
			}
		}
		return false
	case "mix", "dart", "flutter", "swift", "dotnet":
		return firstNonFlagArg(args) == "test"
	}

	if classifyScriptInterpreter(cmd) == "python" {
		for i := 0; i < len(args); i++ {
			if args[i] == "-m" && i+1 < len(args) {
				mod := strings.ToLower(args[i+1])
				switch mod {
				case "pytest", "unittest", "tox", "nox", "ruff", "mypy", "flake8", "pylint":
					return true
				}
				return false
			}
		}
		return false
	}
	if strings.HasPrefix(cmd, "godot") {
		for _, a := range args {
			if containsAnyToken(a, "--test", "gut", "gdunit") {
				return true
			}
		}
		return false
	}
	if strings.HasPrefix(cmdRaw, "./") || strings.HasPrefix(cmdRaw, "/") {
		return containsAnyToken(cmd, "test", "check", "verify")
	}
	return false
}

func stripCommandPrefixesForTestCheck(argv []string) []string {
	i := 0
	for i < len(argv) {
		tok := argv[i]
		if isShellEnvAssignment(tok) {
			i++
			continue
		}
		base := strings.ToLower(path.Base(tok))
		switch base {
		case "if", "then", "else", "elif", "do", "while", "until", "!", "time", "command", "exec", "nohup", "builtin", "xvfb-run":
			i++
			continue
		case "env", "sudo", "nice", "timeout":
			i++
			for i < len(argv) {
				if argv[i] == "--" {
					i++
					break
				}
				if strings.HasPrefix(argv[i], "-") {
					if wrapperOptionTakesArg(base, argv[i]) && i+1 < len(argv) {
						i += 2
						continue
					}
					i++
					continue
				}
				if base == "env" && isShellEnvAssignment(argv[i]) {
					i++
					continue
				}
				if base == "timeout" {
					i++ // skip duration positional argument
				}
				break
			}
			continue
		}
		break
	}
	return argv[i:]
}

func extractShellDashCScript(args []string) (string, bool) {
	skipNext := false
	nextIsScript := false
	for _, tok := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if nextIsScript {
			return tok, true
		}
		if tok == "--" {
			continue
		}
		if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+") {
			hasCmd, takesArg := parseShellInterpShortFlag(tok)
			if hasCmd {
				nextIsScript = true
			}
			if takesArg {
				skipNext = true
			}
			continue
		}
		return "", false
	}
	return "", false
}

func firstNonFlagArg(args []string) string {
	return nthNonFlagArg(args, 1)
}

func nthNonFlagArg(args []string, n int) string {
	count := 0
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			continue
		}
		count++
		if count == n {
			return strings.ToLower(a)
		}
	}
	return ""
}

func containsAnyToken(s string, needles ...string) bool {
	lower := strings.ToLower(s)
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// splitShellSimpleCommands splits a shell script into simple command argv slices,
// honoring quotes, escapes, line continuations, comments, and redirections.
func splitShellSimpleCommands(script string) [][]string {
	var cmds [][]string
	var cur []string
	flush := func() {
		if len(cur) > 0 {
			cmds = append(cmds, cur)
			cur = nil
		}
	}
	i := 0
	n := len(script)
	for i < n {
		c := script[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if adv := lineContinuationLen(script, i); adv > 0 {
			i += adv
			continue
		}
		if c == '#' {
			for i < n && script[i] != '\n' {
				i++
			}
			continue
		}
		if nextIdx, isRedir, _, _, _, _, _ := skipShellRedirection(script, i, maxShellGuardDepth); isRedir {
			i = nextIdx
			continue
		}
		if c == '\n' || c == ';' || c == '|' || c == '&' || c == '(' || c == ')' || c == '{' || c == '}' {
			flush()
			i++
			continue
		}
		tok, nextIdx, _, _, _ := readShellWord(script, i, maxShellGuardDepth)
		if nextIdx <= i {
			i++
			continue
		}
		i = nextIdx
		if tok != "" {
			cur = append(cur, tok)
		}
	}
	flush()
	return cmds
}
