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

// isDisallowedMakeLikeFlag rejects non-executing modes for make/just/task, including
// bundled short flags (e.g. `make -rn test`, `make -q test`, `make -t test`, `just -n test`).
func isDisallowedMakeLikeFlag(cmd, arg string) bool {
	if !strings.HasPrefix(arg, "-") || arg == "-" || arg == "--" {
		return false
	}
	if strings.HasPrefix(arg, "--") {
		switch arg {
		case "--dry-run", "--just-print", "--recon", "--question", "--touch", "--version", "--help", "--list", "--summary":
			return true
		}
		return false
	}
	short := arg[1:]
	if cmd == "make" {
		return strings.ContainsAny(short, "nqtvh")
	}
	return strings.ContainsAny(short, "nvVhl")
}

func isDynAt(dyn []bool, idx int) bool {
	return idx >= 0 && idx < len(dyn) && dyn[idx]
}

func matchRecognizedTestArgv(rawArgv []string, rawDyn []bool, depth int) bool {
	argv, dyn, ok := stripCommandPrefixesForTestCheck(rawArgv, rawDyn)
	if !ok || len(argv) == 0 {
		return false
	}
	cmdRaw := argv[0]
	cmd := strings.ToLower(path.Base(cmdRaw))
	args := argv[1:]
	var argDyn []bool
	if len(dyn) > 1 {
		argDyn = dyn[1:]
	}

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
		sub, ok := firstNonFlagArg(args, argDyn)
		return ok && (sub == "test" || sub == "vet")
	case "npm", "pnpm", "yarn", "bun":
		sub, ok := firstNonFlagArg(args, argDyn)
		if !ok {
			return false
		}
		switch sub {
		case "test", "check", "lint", "typecheck", "verify":
			return true
		case "run":
			script, ok := nthNonFlagArg(args, argDyn, 2)
			return ok && containsAnyToken(script, "test", "check", "lint", "typecheck", "verify")
		}
		return false
	case "cargo":
		for i, a := range args {
			if isDynAt(argDyn, i) {
				return false
			}
			if strings.HasPrefix(a, "+") || strings.HasPrefix(a, "-") {
				continue
			}
			la := strings.ToLower(a)
			return la == "test" || la == "check" || la == "clippy" || la == "nextest"
		}
		return false
	case "mvn", "mvnw", "gradle", "gradlew":
		//Why: Fail closed on any dynamic argument (e.g. `X=--version mvn "$X" test`)
		// so runtime flag injection cannot exit 0 without executing tests.
		for i := range args {
			if isDynAt(argDyn, i) {
				return false
			}
		}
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
		//Why: Fail closed on any dynamic argument (since options like `-n` are valid
		// after goals, e.g. `make test "$X"`) and reject dry-run/non-executing flags
		// including bundled short flags (`make -rn test`, `make -q test`, `make -t test`).
		for i, a := range args {
			if isDynAt(argDyn, i) || isDisallowedMakeLikeFlag(cmd, a) {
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
		sub, ok := firstNonFlagArg(args, argDyn)
		return ok && sub == "test"
	}

	if classifyScriptInterpreter(cmd) == "python" {
		for i := 0; i < len(args); i++ {
			if isDynAt(argDyn, i) {
				return false
			}
			if args[i] == "-m" && i+1 < len(args) {
				if isDynAt(argDyn, i+1) {
					return false
				}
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
		for i := range args {
			if isDynAt(argDyn, i) {
				return false
			}
		}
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

// allowedTestWrapperOption allowlists wrapper flags that always proceed to execute
// the wrapped command, rejecting early-exit options like `--version`, `--help`, or `-h`.
func allowedTestWrapperOption(wrapper, opt string) (takesArg, ok bool) {
	switch wrapper {
	case "env":
		switch opt {
		case "-i", "--ignore-environment":
			return false, true
		case "-u", "--unset", "-C", "--chdir":
			return true, true
		}
		if strings.HasPrefix(opt, "--unset=") || strings.HasPrefix(opt, "--chdir=") {
			return false, true
		}
	case "timeout":
		switch opt {
		case "--preserve-status", "--foreground", "-v", "--verbose":
			return false, true
		case "-s", "--signal", "-k", "--kill-after":
			return true, true
		}
		if strings.HasPrefix(opt, "--signal=") || strings.HasPrefix(opt, "--kill-after=") {
			return false, true
		}
	case "nice":
		if opt == "-n" || opt == "--adjustment" {
			return true, true
		}
		if strings.HasPrefix(opt, "--adjustment=") {
			return false, true
		}
	case "sudo":
		switch opt {
		case "-E", "--preserve-env", "-n", "--non-interactive", "-H", "--set-home":
			return false, true
		case "-u", "--user", "-g", "--group":
			return true, true
		}
		if strings.HasPrefix(opt, "--user=") || strings.HasPrefix(opt, "--group=") {
			return false, true
		}
	}
	return false, false
}

func stripCommandPrefixesForTestCheck(argv []string, dyn []bool) ([]string, []bool, bool) {
	i := 0
	for i < len(argv) {
		tok := argv[i]
		if isShellEnvAssignment(tok) {
			i++
			continue
		}
		if isDynAt(dyn, i) {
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
				//Why: Reject dynamic wrapper options/durations and non-allowlisted flags
				// (e.g. `env --version`, `nice --help`, `timeout "$X"`) so wrapper
				// early-exit flags cannot forge `[test]` evidence with exit code 0.
				if isDynAt(dyn, i) {
					return nil, nil, false
				}
				if argv[i] == "--" {
					i++
					break
				}
				if strings.HasPrefix(argv[i], "-") {
					takesArg, allowed := allowedTestWrapperOption(base, argv[i])
					if !allowed {
						return nil, nil, false
					}
					if takesArg {
						if i+1 >= len(argv) || isDynAt(dyn, i+1) {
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
	if i < len(argv) && isDynAt(dyn, i) {
		return nil, nil, false
	}
	var tailDyn []bool
	if i < len(dyn) {
		tailDyn = dyn[i:]
	}
	return argv[i:], tailDyn, true
}

// isAllowedTestShellOptionName allowlists `sh`/`bash -o <opt>` names that preserve
// command execution, rejecting non-executing options like `noexec`.
func isAllowedTestShellOptionName(opt string) bool {
	switch strings.ToLower(opt) {
	case "pipefail", "errexit", "nounset", "xtrace", "posix", "allexport", "noclobber", "noglob", "verbose":
		return true
	}
	return false
}

// parseAllowedTestShellFlag allowlists shell interpreter flags before `-c` command_string,
// rejecting non-executing flags like `-n`, `-D`, `--dump-strings`, `--version`, or `--help`.
func parseAllowedTestShellFlag(tok string) (hasCmd, takesOptArg, ok bool) {
	if tok == "--login" {
		return false, false, true
	}
	if !strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "--") || len(tok) < 2 {
		return false, false, false
	}
	for _, r := range tok[1:] {
		switch r {
		case 'c':
			hasCmd = true
		case 'o':
			takesOptArg = true
		case 'e', 'u', 'x', 'l', 'a', 'f', 'v':
			// safe executable shell flags
		default:
			return false, false, false
		}
	}
	return hasCmd, takesOptArg, true
}

func extractShellDashCScript(args []string, dyn []bool) (string, bool) {
	expectOptArg := false
	hasCmdFlag := false
	flagsDone := false
	for i, tok := range args {
		if expectOptArg {
			if isDynAt(dyn, i) || !isAllowedTestShellOptionName(tok) {
				return "", false
			}
			expectOptArg = false
			continue
		}
		if !flagsDone && tok == "--" {
			flagsDone = true
			continue
		}
		if !flagsDone && (strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+")) {
			if isDynAt(dyn, i) {
				return "", false
			}
			hasCmd, takesOptArg, allowed := parseAllowedTestShellFlag(tok)
			if !allowed {
				return "", false
			}
			if hasCmd {
				hasCmdFlag = true
			}
			if takesOptArg {
				expectOptArg = true
			}
			continue
		}
		if hasCmdFlag {
			if isDynAt(dyn, i) {
				return "", false
			}
			return tok, true
		}
		return "", false
	}
	return "", false
}

func firstNonFlagArg(args []string, dyn []bool) (string, bool) {
	return nthNonFlagArg(args, dyn, 1)
}

func nthNonFlagArg(args []string, dyn []bool, n int) (string, bool) {
	count := 0
	for i, a := range args {
		//Why: Fail closed if any dynamic word appears before or at the classified
		// subcommand/script position so runtime expansion cannot spoof test targets.
		if isDynAt(dyn, i) {
			return "", false
		}
		if strings.HasPrefix(a, "-") {
			continue
		}
		count++
		if count == n {
			return strings.ToLower(a), true
		}
	}
	return "", false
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
