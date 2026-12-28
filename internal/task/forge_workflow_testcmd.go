package task

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// isRecognizedTestCommand parses a shell command with mvdan.cc/sh/v3/syntax and
// verifies that it is a single-step invocation of a recognized test, lint, vet, or
// verification runner whose non-zero exit status cannot be masked by shell control flow.
func isRecognizedTestCommand(command string) bool {
	//Why: Enforce a strict single-step contract (one top-level simple CallExpr, optional
	// `time` prefix, zero `&&`/`||`/`|` chaining, zero multi-line scripts, and zero
	// helper commands like `cd`/`gofmt`/`set -e`) so control-flow masking, shell-state
	// poisoning, directory-escape chains, and helper side effects are eliminated as a class.
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(command), "")
	if err != nil || len(file.Stmts) != 1 {
		return false
	}
	if hasTestCmdOrProcSubst(file) {
		//Why: Reject command/process substitutions (`$(...)`, `<(...)`, `>(...)`) anywhere
		// in a test-evidence command so arbitrary staging/side-effect commands cannot hide inside args.
		return false
	}
	stmt := file.Stmts[0]
	if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || hasUnsafeTestStmtRedirs(stmt) {
		return false
	}
	if tc, ok := stmt.Cmd.(*syntax.TimeClause); ok {
		stmt = tc.Stmt
		if stmt == nil || stmt.Negated || stmt.Background || stmt.Coprocess || hasUnsafeTestStmtRedirs(stmt) {
			return false
		}
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok {
		return false
	}
	argv, dyn := decodeCallExprArgvDyn(call)
	if len(argv) == 0 || hasDisallowedLeadingEnvAssigns(argv, dyn) || hasDynamicFirstWord(argv, dyn) {
		return false
	}
	return matchRecognizedTestArgv(argv, dyn)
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

func matchRecognizedTestArgv(rawArgv []string, rawDyn []bool) bool {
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
	//Why: Reject nested shell `-c` wrappers and any dynamic runner argument so
	// static test-evidence validation stays non-recursive and fail-closed.
	if hasAnyDynArg(argDyn, len(args)) {
		return false
	}

	if strings.Contains(cmdRaw, "/") {
		//Why: Reject absolute command paths (`/tmp/fake-check`) and traversal (`./../...`),
		// and prevent local spoofed binaries (`./pytest`) from entering the named-runner switch.
		if !isSafeRelativeSubpath(cmdRaw) {
			return false
		}
		rawBase := path.Base(cmdRaw)
		if rawBase == "gradlew" || rawBase == "mvnw" {
			return matchJVMBuildArgs(rawBase, args)
		}
		return isAllowedRelativeTestScriptName(cmd) && checkForwardedRunnerArgs(args)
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

	if cmd == "python" || cmd == "python3" || strings.HasPrefix(cmd, "python3.") || strings.HasPrefix(cmd, "python2") {
		return matchPythonTestArgs(args)
	}
	if strings.HasPrefix(cmd, "godot") {
		return matchGodotTestArgs(args)
	}
	return false
}

// allowedTestWrapperOption allowlists flags for `timeout` that always proceed to
// execute the wrapped command, rejecting early-exit flags like `--version`/`--help`.
func allowedTestWrapperOption(wrapper, opt string) (takesArg, ok bool) {
	if wrapper != "timeout" {
		return false, false
	}
	switch opt {
	case "--preserve-status", "--foreground", "-v", "--verbose":
		return false, true
	case "-s", "--signal", "-k", "--kill-after":
		return true, true
	}
	if strings.HasPrefix(opt, "--signal=") || strings.HasPrefix(opt, "--kill-after=") {
		return false, true
	}
	return false, false
}

// stripCommandPrefixesForTestCheck strips allowlisted inline env assignments and
// the narrow set of test-execution wrappers (`time`, `timeout`, `xvfb-run`).
// Other wrappers (`sudo`, `env`, `nice`, `nohup`, `command`, `builtin`, `exec`)
// and nested `sh -c`/`bash -c` shells are intentionally excluded.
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
		if strings.ContainsAny(tok, "/~") {
			//Why: Only accept bare wrapper command names (never `/tmp/time`, `./timeout`,
			// or `~/time`) so attacker-controlled wrapper paths cannot forge test evidence.
			break
		}
		base := strings.ToLower(tok)
		switch base {
		case "time", "xvfb-run":
			i++
			continue
		case "timeout":
			i++
			for i < len(argv) {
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
				i++ // skip duration positional argument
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

// isAllowedRelativeTestScriptName checks delimiter-separated basename tokens
// (e.g. `test.sh`, `run_tests.sh`, `verify-all.sh`) so spoofed local runner
// binaries like `./pytest` or `./ctest` do not match by substring.
func isAllowedRelativeTestScriptName(base string) bool {
	parts := strings.FieldsFunc(strings.ToLower(base), func(r rune) bool {
		return r == '-' || r == '_' || r == '.'
	})
	for _, p := range parts {
		switch p {
		case "test", "tests", "check", "verify":
			return true
		}
	}
	return false
}
