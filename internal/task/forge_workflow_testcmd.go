package task

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxTestCmdDepth = 4

// isRecognizedTestCommandDepth parses a shell script with mvdan.cc/sh/v3/syntax and
// checks whether at least one executed command invokes a recognized test, lint, vet,
// or verification runner whose non-zero exit status cannot be masked by shell control flow.
func isRecognizedTestCommandDepth(command string, depth int) bool {
	if depth > maxTestCmdDepth {
		return false
	}
	//Why: Walk the AST directly and fail closed on parse errors, negation (!), OR-fallback (||),
	// background (&), coprocesses, pipelines (|), or grouping constructs so `go test || true`,
	// `go test && echo ok\ntrue`, `false && set -e\ngo test\ntrue`, `! go test`, and
	// `go test | cat` cannot forge verified `[test]` checkpoint evidence with exit code 0.
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil || len(file.Stmts) == 0 {
		return false
	}

	//Why: Strict allowlist contract (instead of simulating Bash control flow / errexit):
	//   1) A single top-level statement: simple CallExpr, optional `time`, or terminal `&&`
	//      chain (no `set` inside `&&`).
	//   2) A multi-line script whose FIRST statement is an unconditional `set -e` /
	//      `set -euo pipefail` / `set -o errexit`, followed exclusively by simple single
	//      CallExpr (or benign declarative) statements with no `set +e` and no `&&`/`||`/`|`.
	if len(file.Stmts) == 1 {
		matched, unsafe := evalSingleTestStmt(file.Stmts[0], true, depth)
		return matched && !unsafe
	}
	firstArgv, ok := decodeSimpleCallArgv(file.Stmts[0])
	if !ok {
		return false
	}
	enabled, changed := inspectSetErrexit(firstArgv)
	if !changed || !enabled {
		return false
	}
	matched := false
	for _, stmt := range file.Stmts[1:] {
		if stmt == nil {
			continue
		}
		if stmt.Negated || stmt.Background || stmt.Coprocess {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case nil, *syntax.DeclClause, *syntax.LetClause, *syntax.ArithmCmd, *syntax.TestClause:
			continue
		case *syntax.TimeClause:
			argv, dyn, ok := decodeSimpleCallArgvDyn(cmd.Stmt)
			if !ok || hasDynamicFirstWord(argv, dyn) || hasDisallowedTestBuiltin(argv) {
				return false
			}
			if _, changed := inspectSetErrexit(stripLeadingEnvAssigns(argv)); changed {
				return false
			}
			if matchRecognizedTestArgv(argv, dyn, depth) {
				matched = true
			}
		case *syntax.CallExpr:
			argv, dyn := decodeCallExprArgvDyn(cmd)
			if len(argv) == 0 {
				continue
			}
			if hasDynamicFirstWord(argv, dyn) || hasDisallowedTestBuiltin(argv) {
				return false
			}
			if _, changed := inspectSetErrexit(stripLeadingEnvAssigns(argv)); changed {
				return false
			}
			if matchRecognizedTestArgv(argv, dyn, depth) {
				matched = true
			}
		default:
			return false
		}
	}
	return matched
}

// hasDisallowedTestBuiltin rejects shell control-flow keywords and builtins that
// terminate the shell, mutate errexit/shell state, or dynamically evaluate code
// (even when preceded by env assignments like `FOO=1 set +e`).
func hasDisallowedTestBuiltin(argv []string) bool {
	for _, tok := range argv {
		if isShellEnvAssignment(tok) {
			continue
		}
		switch strings.ToLower(tok) {
		case "!", "if", "then", "else", "elif", "fi", "while", "until", "for", "case",
			"exit", "exec", "trap", "eval", "source", ".", "command", "builtin", "return", "shopt", "alias":
			return true
		}
		return false
	}
	return false
}

func stripLeadingEnvAssigns(argv []string) []string {
	i := 0
	for i < len(argv) && isShellEnvAssignment(argv[i]) {
		i++
	}
	return argv[i:]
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

func matchRecognizedTestArgv(rawArgv []string, rawDyn []bool, depth int) bool {
	argv, dyn, ok := stripCommandPrefixesForTestCheck(rawArgv, rawDyn)
	if !ok || len(argv) == 0 {
		return false
	}
	cmdRaw := argv[0]
	cmd := strings.ToLower(path.Base(cmdRaw))
	args := argv[1:]
	argDyn := dyn[1:]

	switch cmd {
	case "bash", "sh", "zsh", "dash", "ksh":
		if subcmd, ok := extractShellDashCScript(args, argDyn); ok {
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

func stripCommandPrefixesForTestCheck(argv []string, dyn []bool) ([]string, []bool, bool) {
	isDyn := func(idx int) bool {
		return idx < len(dyn) && dyn[idx]
	}
	i := 0
	for i < len(argv) {
		tok := argv[i]
		if isShellEnvAssignment(tok) {
			i++
			continue
		}
		if isDyn(i) {
			return nil, nil, false
		}
		base := strings.ToLower(path.Base(tok))
		switch base {
		case "time", "command", "exec", "nohup", "builtin", "xvfb-run":
			i++
			continue
		case "env", "sudo", "nice", "timeout":
			i++
			for i < len(argv) {
				//Why: Reject dynamic wrapper options/durations (e.g. `X=--version; timeout "$X" go test`)
				// so runtime flag injection cannot exit 0 without running the test runner.
				if isDyn(i) {
					return nil, nil, false
				}
				if argv[i] == "--" {
					i++
					break
				}
				if strings.HasPrefix(argv[i], "-") {
					if wrapperOptionTakesArg(base, argv[i]) && i+1 < len(argv) {
						if isDyn(i + 1) {
							return nil, nil, false
						}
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
	if i < len(argv) && isDyn(i) {
		return nil, nil, false
	}
	var tailDyn []bool
	if i < len(dyn) {
		tailDyn = dyn[i:]
	}
	return argv[i:], tailDyn, true
}

func extractShellDashCScript(args []string, dyn []bool) (string, bool) {
	skipNext := false
	hasCmdFlag := false
	flagsDone := false
	for i, tok := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if !flagsDone && tok == "--" {
			flagsDone = true
			continue
		}
		if !flagsDone && (strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+")) {
			if i < len(dyn) && dyn[i] {
				return "", false
			}
			hasCmd, takesArg := parseShellInterpShortFlag(tok)
			if hasCmd {
				hasCmdFlag = true
			}
			if takesArg {
				skipNext = true
			}
			continue
		}
		if hasCmdFlag {
			if i < len(dyn) && dyn[i] {
				return "", false
			}
			return tok, true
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

func hasDynamicWordPart(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	dynamic := false
	syntax.Walk(w, func(n syntax.Node) bool {
		if dynamic || n == nil {
			return false
		}
		switch n.(type) {
		case *syntax.ParamExp, *syntax.ArithmExp, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ExtGlob:
			dynamic = true
			return false
		}
		return true
	})
	return dynamic
}

func hasDynamicFirstWord(argv []string, dyn []bool) bool {
	for i, tok := range argv {
		if isShellEnvAssignment(tok) {
			continue
		}
		return i < len(dyn) && dyn[i]
	}
	return false
}

func decodeCallExprArgvDyn(cmd *syntax.CallExpr) ([]string, []bool) {
	argv := make([]string, 0, len(cmd.Assigns)+len(cmd.Args))
	dyn := make([]bool, 0, len(cmd.Assigns)+len(cmd.Args))
	for _, a := range cmd.Assigns {
		if a.Name != nil {
			val, _ := decodeWordStatic(a.Value)
			argv = append(argv, a.Name.Value+"="+val)
			dyn = append(dyn, false)
		}
	}
	for _, w := range cmd.Args {
		tok, _ := decodeWordStatic(w)
		//Why: Preserve zero-length argv entries so `sh -c '' 'go test'` keeps argv
		// positions intact instead of promoting `$0` into the `-c` script slot.
		argv = append(argv, tok)
		dyn = append(dyn, hasDynamicWordPart(w))
	}
	return argv, dyn
}

func decodeSimpleCallArgv(stmt *syntax.Stmt) ([]string, bool) {
	argv, _, ok := decodeSimpleCallArgvDyn(stmt)
	return argv, ok
}

func decodeSimpleCallArgvDyn(stmt *syntax.Stmt) ([]string, []bool, bool) {
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess {
		return nil, nil, false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return nil, nil, false
	}
	argv, dyn := decodeCallExprArgvDyn(call)
	return argv, dyn, true
}

func evalSingleTestStmt(stmt *syntax.Stmt, allowAndChain bool, depth int) (matched, unsafe bool) {
	if stmt == nil {
		return false, false
	}
	if stmt.Negated || stmt.Background || stmt.Coprocess {
		return false, true
	}
	switch cmd := stmt.Cmd.(type) {
	case nil, *syntax.DeclClause, *syntax.LetClause, *syntax.ArithmCmd, *syntax.TestClause:
		return false, false
	case *syntax.TimeClause:
		return evalSingleTestStmt(cmd.Stmt, allowAndChain, depth)
	case *syntax.BinaryCmd:
		if !allowAndChain || cmd.Op != syntax.AndStmt {
			return false, true
		}
		lm, lu := evalSingleTestStmt(cmd.X, true, depth)
		if lu {
			return false, true
		}
		rm, ru := evalSingleTestStmt(cmd.Y, true, depth)
		if ru {
			return false, true
		}
		return lm || rm, false
	case *syntax.CallExpr:
		argv, dyn := decodeCallExprArgvDyn(cmd)
		if len(argv) == 0 {
			return false, false
		}
		if hasDynamicFirstWord(argv, dyn) || hasDisallowedTestBuiltin(argv) {
			return false, true
		}
		if _, changed := inspectSetErrexit(stripLeadingEnvAssigns(argv)); changed {
			return false, true
		}
		return matchRecognizedTestArgv(argv, dyn, depth), false
	default:
		return false, true
	}
}
