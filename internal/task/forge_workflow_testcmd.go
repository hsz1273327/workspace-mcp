package task

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxTestCmdDepth = 4

type shellSimpleCmd struct {
	argv     []string
	sepAfter string
}

// isRecognizedTestCommandDepth tokenizes a shell script into simple commands and
// checks whether at least one executed command invokes a recognized test, lint, vet,
// or verification runner whose non-zero exit status cannot be masked by shell control flow.
func isRecognizedTestCommandDepth(command string, depth int) bool {
	if depth > maxTestCmdDepth {
		return false
	}
	//Why: Preserve shell control operators and fail closed on negation (!), OR-fallback (||),
	// background (&), pipelines (|), or grouping constructs so `go test || true`,
	// `true || go test`, `! go test`, `go test | cat`, and `go test; true` cannot forge
	// verified `[test]` checkpoint evidence with exit code 0.
	cmds, hasUnsafeOp := splitShellSimpleCommandsChecked(command)
	if hasUnsafeOp || len(cmds) == 0 {
		return false
	}

	errexit := false
	for idx, item := range cmds {
		if len(item.argv) == 0 {
			continue
		}
		if hasControlFlowKeyword(item.argv) {
			return false
		}
		if nextErrexit, changed := inspectSetErrexit(item.argv); changed {
			errexit = nextErrexit
			continue
		}
		if matchRecognizedTestArgv(item.argv, depth) {
			// A recognized test command is failure-preserving if:
			// - it is the last command in the script, OR
			// - it is chained with `&&` (failure short-circuits with non-zero exit), OR
			// - `set -e` / `set -o errexit` is active before this command runs.
			isLast := idx == len(cmds)-1
			if isLast || item.sepAfter == "&&" || errexit {
				return true
			}
		}
	}
	return false
}

func hasControlFlowKeyword(argv []string) bool {
	for _, tok := range argv {
		if isShellEnvAssignment(tok) {
			continue
		}
		switch strings.ToLower(tok) {
		case "!", "if", "then", "else", "elif", "fi", "while", "until", "for", "case":
			return true
		}
		return false
	}
	return false
}

func inspectSetErrexit(argv []string) (bool, bool) {
	if len(argv) < 2 || argv[0] != "set" {
		return false, false
	}
	changed := false
	enabled := false
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--" {
			break
		}
		if tok == "-o" && i+1 < len(argv) {
			if argv[i+1] == "errexit" {
				enabled = true
				changed = true
			}
			i++
			continue
		}
		if tok == "+o" && i+1 < len(argv) {
			if argv[i+1] == "errexit" {
				enabled = false
				changed = true
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 'e') {
			enabled = true
			changed = true
		} else if strings.HasPrefix(tok, "+") && len(tok) > 1 && strings.ContainsRune(tok[1:], 'e') {
			enabled = false
			changed = true
		}
	}
	return enabled, changed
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
		case "time", "command", "exec", "nohup", "builtin", "xvfb-run":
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

// splitShellSimpleCommandsChecked parses a shell script with mvdan.cc/sh/v3/syntax
// into simple commands along with the separator following each command, and fails closed
// on parse errors, negation (!), OR-fallback (||), pipelines (|), background (&),
// coprocesses, subshells, blocks, and compound control-flow constructs.
func splitShellSimpleCommandsChecked(script string) ([]shellSimpleCmd, bool) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
	if err != nil {
		return nil, true
	}
	var out []shellSimpleCmd
	for _, stmt := range file.Stmts {
		if unsafe := collectSimpleTestStmt(stmt, ";", &out); unsafe {
			return nil, true
		}
	}
	return out, false
}

func collectSimpleTestStmt(stmt *syntax.Stmt, sepAfter string, out *[]shellSimpleCmd) bool {
	if stmt == nil {
		return false
	}
	if stmt.Negated || stmt.Background || stmt.Coprocess {
		return true
	}
	switch cmd := stmt.Cmd.(type) {
	case nil:
		return false
	case *syntax.BinaryCmd:
		if cmd.Op != syntax.AndStmt {
			// Reject `||`, `|`, and `|&` fail-closed.
			return true
		}
		return collectSimpleTestStmt(cmd.X, "&&", out) || collectSimpleTestStmt(cmd.Y, sepAfter, out)
	case *syntax.CallExpr:
		argv := make([]string, 0, len(cmd.Assigns)+len(cmd.Args))
		for _, a := range cmd.Assigns {
			if a.Name != nil {
				val, _ := decodeWordStatic(a.Value)
				argv = append(argv, a.Name.Value+"="+val)
			}
		}
		for _, w := range cmd.Args {
			tok, _ := decodeWordStatic(w)
			if tok != "" {
				argv = append(argv, tok)
			}
		}
		if len(argv) > 0 {
			*out = append(*out, shellSimpleCmd{argv: argv, sepAfter: sepAfter})
		}
		return false
	default:
		return true
	}
}
