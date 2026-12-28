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
	if hasTestCmdOrProcSubst(file) {
		//Why: Reject command/process substitutions (`$(...)`, `<(...)`, `>(...)`) anywhere
		// in a test-evidence command (including helper args like `: $(printf ... > Makefile)`
		// and `[[ -n $(...) ]]`) so arbitrary staging/side-effect commands cannot hide inside helpers.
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
		if hasUnsafeTestStmtRedirs(stmt) {
			return false
		}
		if stmt.Negated || stmt.Background || stmt.Coprocess {
			return false
		}
		switch cmd := stmt.Cmd.(type) {
		case nil, *syntax.LetClause, *syntax.ArithmCmd, *syntax.TestClause:
			continue
		case *syntax.DeclClause:
			if !isAllowedTestDeclClause(cmd) {
				return false
			}
			continue
		case *syntax.TimeClause:
			argv, dyn, ok := decodeSimpleCallArgvDyn(cmd.Stmt)
			if !ok || hasDisallowedLeadingEnvAssigns(argv, dyn) || hasDynamicFirstWord(argv, dyn) {
				return false
			}
			rest, restDyn := stripLeadingEnvAssignsDyn(argv, dyn)
			if _, changed := inspectSetErrexit(rest); changed {
				return false
			}
			if matchRecognizedTestArgv(argv, dyn, depth) {
				matched = true
			} else if !isAllowedTestHelperCommand(rest, restDyn) {
				return false
			}
		case *syntax.CallExpr:
			argv, dyn := decodeCallExprArgvDyn(cmd)
			if len(argv) == 0 {
				continue
			}
			if hasDisallowedLeadingEnvAssigns(argv, dyn) || hasDynamicFirstWord(argv, dyn) {
				return false
			}
			rest, restDyn := stripLeadingEnvAssignsDyn(argv, dyn)
			if _, changed := inspectSetErrexit(rest); changed {
				return false
			}
			if matchRecognizedTestArgv(argv, dyn, depth) {
				matched = true
			} else if !isAllowedTestHelperCommand(rest, restDyn) {
				return false
			}
		default:
			return false
		}
	}
	return matched
}

// isAllowedTestHelperCommand strictly allowlists harmless setup/reporting commands
// that may accompany a recognized test command in a `&&` chain or `set -e` script.
//
// Why: An allowlist eliminates shell-state poisoning (`hash -p /bin/true go`, `enable`,
// `alias`, `read`, `unset PATH`) and staging commands (`mkdir`/`printf`) without playing
// denylist whack-a-mole.
func isAllowedTestHelperCommand(rest []string, restDyn []bool) bool {
	if len(rest) == 0 {
		return true
	}
	switch strings.ToLower(rest[0]) {
	case "cd", "pushd":
		//Why: Constrain `cd`/`pushd` in test commands to static relative paths within
		// the repository working tree: reject dynamic expansions (`cd $PWD/..`,
		// `cd $TEST_DIR`), bare `cd --` (which jumps to $HOME), and absolute/`..` paths.
		if len(restDyn) > 1 && hasAnyDynArg(restDyn[1:], len(restDyn)-1) {
			return false
		}
		args := rest[1:]
		if len(args) > 0 && args[0] == "--" {
			if len(args) != 2 {
				return false
			}
			args = args[1:]
		}
		return len(args) == 1 && isSafeRelativeSubpath(args[0])
	case "gofmt", "goimports":
		//Why: Allow only read-only formatting checks (`-l`, `-d`, `-e`, `-s`) on safe
		// relative paths so helpers cannot mutate files via `-w` or `-r` before tests run.
		if len(restDyn) > 1 && hasAnyDynArg(restDyn[1:], len(restDyn)-1) {
			return false
		}
		for _, a := range rest[1:] {
			if strings.HasPrefix(a, "-") {
				switch a {
				case "-l", "-d", "-e", "-s":
					continue
				default:
					return false
				}
			}
			if !isSafeRelativeSubpath(a) {
				return false
			}
		}
		return true
	case "popd", "pwd", "echo", "true", "test", "[", ":":
		return true
	}
	return false
}

func stripLeadingEnvAssignsDyn(argv []string, dyn []bool) ([]string, []bool) {
	i := 0
	for i < len(argv) && isShellEnvAssignment(argv[i]) {
		i++
	}
	var restDyn []bool
	if i < len(dyn) {
		restDyn = dyn[i:]
	}
	return argv[i:], restDyn
}

// inspectSetErrexit returns (errexitEnabled, isSetCmd). It strictly allowlists only
// safe shell-strictness options (`-e`, `-u`, `-o errexit|pipefail|nounset`) so
// state-mutating flags such as `-a` / `-o allexport` or `+e` are always rejected.
func inspectSetErrexit(argv []string) (bool, bool) {
	if len(argv) < 2 || argv[0] != "set" {
		return false, false
	}
	enabled := false
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "-o" {
			if i+1 >= len(argv) {
				return false, true
			}
			switch argv[i+1] {
			case "errexit":
				enabled = true
			case "pipefail", "nounset":
				// safe strictness option
			default:
				return false, true
			}
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") && len(tok) > 1 && !strings.HasPrefix(tok, "--") {
			for j := 1; j < len(tok); j++ {
				switch tok[j] {
				case 'e':
					enabled = true
				case 'u':
					// safe strictness option
				case 'o':
					if j != len(tok)-1 || i+1 >= len(argv) {
						return false, true
					}
					switch argv[i+1] {
					case "errexit":
						enabled = true
					case "pipefail", "nounset":
					default:
						return false, true
					}
					i++
				default:
					return false, true
				}
			}
			continue
		}
		return false, true
	}
	return enabled, true
}

// hasDisallowedLeadingEnvAssigns enforces isAllowedTestEnvAssignment on EVERY
// leading assignment in a CallExpr (including bare assignment-only statements
// like `MAKEFLAGS=-i` or `PATH=/tmp`) so they cannot persist into later commands.
func hasDisallowedLeadingEnvAssigns(argv []string, dyn []bool) bool {
	for i, tok := range argv {
		if !isShellEnvAssignment(tok) {
			break
		}
		if isDynAt(dyn, i) || !isAllowedTestEnvAssignment(tok) {
			return true
		}
	}
	return false
}

func isDynAt(dyn []bool, idx int) bool {
	return idx >= 0 && idx < len(dyn) && dyn[idx]
}

func hasAnyDynArg(dyn []bool, n int) bool {
	for i := 0; i < n && i < len(dyn); i++ {
		if dyn[i] {
			return true
		}
	}
	return false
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

	//Why: Shell `-c` handles its own strict option allowlist and recursive script check;
	// all other runners fail closed on any dynamic argument so runtime expansion cannot
	// inject `--version`, `--help`, `-n`, `--no-run`, or `--collect-only`.
	switch cmd {
	case "bash", "sh", "zsh", "dash", "ksh":
		if subcmd, ok := extractShellDashCScript(args, argDyn); ok {
			return isRecognizedTestCommandDepth(subcmd, depth+1)
		}
		return false
	}
	if hasAnyDynArg(argDyn, len(args)) {
		return false
	}

	switch cmd {
	case "golangci-lint", "staticcheck", "govulncheck",
		"vitest", "jest", "mocha", "playwright", "cypress", "tsc",
		"pytest", "tox", "nox", "ruff", "mypy", "flake8", "pylint",
		"ctest", "rspec", "phpunit":
		return matchStandaloneRunnerArgs(cmd, args)
	case "go":
		return matchGoTestArgs(args)
	case "npm", "pnpm", "yarn", "bun":
		return matchNodePkgMgrArgs(args)
	case "cargo":
		return matchCargoArgs(args)
	case "mvn", "mvnw", "gradle", "gradlew":
		return matchJVMBuildArgs(cmd, args)
	case "make", "just", "task":
		return matchMakeLikeArgs(cmd, args)
	case "mix", "dart", "flutter", "swift", "dotnet":
		return matchSimpleSubcommandTestArgs(cmd, args)
	}

	if classifyScriptInterpreter(cmd) == "python" {
		return matchPythonTestArgs(args)
	}
	if strings.HasPrefix(cmd, "godot") {
		return matchGodotTestArgs(args)
	}
	if strings.HasPrefix(cmdRaw, "./") || strings.HasPrefix(cmdRaw, "/") {
		return containsAnyToken(cmd, "test", "check", "verify") && checkForwardedRunnerArgs(args)
	}
	return false
}

// allowedTestWrapperOption allowlists wrapper flags that always proceed to execute
// the wrapped command, rejecting early-exit options like `--version`, `--help`, or `-h`.
func allowedTestWrapperOption(wrapper, opt string) (takesArg, ok bool) {
	switch wrapper {
	case "env":
		//Why: Omit `-C`/`--chdir` from test-evidence `env` wrappers so commands cannot
		// switch into a staged directory outside the repository working tree.
		switch opt {
		case "-i", "--ignore-environment":
			return false, true
		case "-u", "--unset":
			return true, true
		}
		if strings.HasPrefix(opt, "--unset=") {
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
			if isDynAt(dyn, i) || !isAllowedTestEnvAssignment(tok) {
				return nil, nil, false
			}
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
					if isDynAt(dyn, i) || !isAllowedTestEnvAssignment(argv[i]) {
						return nil, nil, false
					}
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

func containsAnyToken(s string, needles ...string) bool {
	lower := strings.ToLower(s)
	for _, needle := range needles {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func isActiveBraceExp(be *syntax.BraceExp) bool {
	//Why: In Bash, `{}` (used by `find -exec ... {}` and `xargs -I{}`) is a literal word,
	// not a brace expansion; only sequence (`{a..z}`) or multi-element (`{bash,-c}`) braces expand.
	return be != nil && (be.Sequence || len(be.Elems) > 1)
}

func hasBraceExpansion(w *syntax.Word) bool {
	if w == nil || len(w.Parts) == 0 {
		return false
	}
	for _, p := range w.Parts {
		if be, ok := p.(*syntax.BraceExp); ok && isActiveBraceExp(be) {
			return true
		}
	}
	//Why: mvdan.cc/sh/v3 leaves unquoted brace expansions as *syntax.Lit until SplitBraces
	// is called; run syntax.SplitBraces on a shallow copy so we detect `{bash,-c}` / `{-n,test}`
	// without mutating the caller's AST or misclassifying quoted literals or `{}`.
	cp := syntax.Word{Parts: append([]syntax.WordPart(nil), w.Parts...)}
	if !syntax.SplitBraces(&cp) {
		return false
	}
	found := false
	syntax.Walk(&cp, func(n syntax.Node) bool {
		if found || n == nil {
			return false
		}
		if be, ok := n.(*syntax.BraceExp); ok && isActiveBraceExp(be) {
			found = true
			return false
		}
		return true
	})
	return found
}

func hasTestCmdOrProcSubst(n syntax.Node) bool {
	found := false
	syntax.Walk(n, func(cur syntax.Node) bool {
		if found || cur == nil {
			return false
		}
		switch cur.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			found = true
			return false
		}
		return true
	})
	return found
}

func hasDynamicWordPart(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	if hasBraceExpansion(w) {
		return true
	}
	dynamic := false
	syntax.Walk(w, func(n syntax.Node) bool {
		if dynamic || n == nil {
			return false
		}
		switch n.(type) {
		case *syntax.ParamExp, *syntax.ArithmExp, *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ExtGlob, *syntax.BraceExp:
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
			//Why: Preserve dynamism on env assignments (e.g. `CGO_ENABLED=$EVIL go test`
			// or indexed/array assignments) so hasDisallowedLeadingEnvAssigns fails closed.
			dyn = append(dyn, a.Index != nil || a.Array != nil || hasDynamicWordPart(a.Value))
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
	if hasUnsafeTestStmtRedirs(stmt) {
		return nil, nil, false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return nil, nil, false
	}
	argv, dyn := decodeCallExprArgvDyn(call)
	return argv, dyn, true
}

// hasUnsafeTestStmtRedirs rejects any redirection on a test-evidence statement
// that could write a fake Makefile/config file (e.g. `echo 'test: ; true' > Makefile`)
// or feed inline test definitions over stdin/heredocs (`make -f - test <<'EOF'`).
func hasUnsafeTestStmtRedirs(stmt *syntax.Stmt) bool {
	if stmt == nil {
		return false
	}
	for _, r := range stmt.Redirs {
		if !isAllowedTestRedir(r) {
			return true
		}
	}
	return false
}

// isAllowedTestRedir strictly allowlists non-staging redirections (`2>&1`, `>/dev/null`,
// `2>/dev/null`) while rejecting file writes, heredocs, here-strings, and input redirects.
func isAllowedTestRedir(r *syntax.Redirect) bool {
	if r == nil {
		return true
	}
	switch r.Op {
	case syntax.DplOut:
		//Why: Allow stdout/stderr fd duplication such as `2>&1` or `1>&2` (static numeric fd or `-`).
		if r.Word == nil || hasDynamicWordPart(r.Word) {
			return false
		}
		w, _ := decodeWordStatic(r.Word)
		return w == "-" || isAllASCII(w, isASCIIDigit)
	case syntax.RdrOut, syntax.AppOut, syntax.RdrClob, syntax.RdrAll, syntax.AppAll:
		//Why: Only allow discarding output to `/dev/null`; reject file-writing redirections
		// that could stage a fake Makefile, config file, or test stub before running a test tool.
		if r.Word == nil || hasDynamicWordPart(r.Word) {
			return false
		}
		w, _ := decodeWordStatic(r.Word)
		return path.Clean(w) == "/dev/null"
	default:
		//Why: Reject heredocs (`<<`, `<<-`, `<<<`), input redirections (`<`, `<>`, `<&`),
		// and any other redirection operator on test-evidence statements.
		return false
	}
}

func evalSingleTestStmt(stmt *syntax.Stmt, allowAndChain bool, depth int) (matched, unsafe bool) {
	if stmt == nil {
		return false, false
	}
	if hasUnsafeTestStmtRedirs(stmt) {
		return false, true
	}
	if stmt.Negated || stmt.Background || stmt.Coprocess {
		return false, true
	}
	switch cmd := stmt.Cmd.(type) {
	case nil, *syntax.LetClause, *syntax.ArithmCmd, *syntax.TestClause:
		return false, false
	case *syntax.DeclClause:
		if !isAllowedTestDeclClause(cmd) {
			return false, true
		}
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
		if hasDisallowedLeadingEnvAssigns(argv, dyn) || hasDynamicFirstWord(argv, dyn) {
			return false, true
		}
		rest, restDyn := stripLeadingEnvAssignsDyn(argv, dyn)
		if _, changed := inspectSetErrexit(rest); changed {
			return false, true
		}
		if matchRecognizedTestArgv(argv, dyn, depth) {
			return true, false
		}
		if !isAllowedTestHelperCommand(rest, restDyn) {
			return false, true
		}
		return false, false
	default:
		return false, true
	}
}

// isAllowedTestEnvAssignment uses a strict allowlist so runner-affecting env vars
// (e.g. MAKEFLAGS=-i, PYTEST_ADDOPTS=--version, npm_config_*) cannot bypass flag allowlists.
func isAllowedTestEnvAssignment(tok string) bool {
	idx := strings.IndexByte(tok, '=')
	if idx <= 0 {
		return false
	}
	key := tok[:idx]
	val := tok[idx+1:]
	switch key {
	case "GOFLAGS":
		switch strings.TrimSpace(val) {
		case "-mod=mod", "-mod=readonly", "-mod=vendor":
			return true
		}
		return false
	//Why: Exclude Go toolchain/path override variables (`GOROOT`, `GOPATH`, `GOCACHE`,
	// `GOMODCACHE`, `GOPROXY`, `GOWORK`, `GOTOOLCHAIN`, `GOEXPERIMENT`) so a crafted
	// toolchain directory cannot replace test execution and exit 0.
	case "CGO_ENABLED", "GOOS", "GOARCH",
		"GOMAXPROCS",
		"GONOSUMDB", "GOPRIVATE", "CI", "TZ", "LANG", "LC_ALL", "NO_COLOR",
		"FORCE_COLOR", "TERM", "COLOR", "RUST_BACKTRACE", "RUST_LOG",
		"CARGO_TERM_COLOR", "NODE_ENV", "PYTHONUNBUFFERED",
		"PYTHONDONTWRITEBYTECODE", "DEBUG", "LOG_LEVEL", "DISPLAY":
		return true
	}
	return strings.HasPrefix(key, "WORKSPACE_MCP_") || strings.HasPrefix(key, "TEST_") || strings.HasPrefix(key, "E2E_")
}

func isAllowedTestDeclClause(cmd *syntax.DeclClause) bool {
	//Why: Validate exported/declared env vars with the same allowlist as inline
	// assignments so `set -e; export MAKEFLAGS=-i; make test` cannot bypass flags.
	for _, a := range cmd.Args {
		if a == nil || a.Name == nil {
			return false
		}
		val := ""
		if a.Value != nil {
			if hasDynamicWordPart(a.Value) {
				return false
			}
			v, _ := decodeWordStatic(a.Value)
			val = v
		}
		if !isAllowedTestEnvAssignment(a.Name.Value + "=" + val) {
			return false
		}
	}
	return true
}
