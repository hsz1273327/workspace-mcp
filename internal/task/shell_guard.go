package task

import (
	"fmt"
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const maxShellGuardDepth = 8

// formatForbiddenShellCLIError returns a clear, tool-specific error message explaining
// why detectForbiddenShellCLI rejected a script or command.
func formatForbiddenShellCLIError(toolName, forbidden string) error {
	switch forbidden {
	case "command-substitution":
		return fmt.Errorf("dynamic command name via command substitution ($(...) or backticks) is not allowed in %s; invoke the target command directly (or use forge_workflow for gh/tea)", toolName)
	case "parse-error":
		return fmt.Errorf("failed to parse shell script in %s (invalid or unsupported bash syntax); refusing to run unparseable command", toolName)
	case "pipe-to-shell":
		return fmt.Errorf("piping input into a shell interpreter (sh/bash/zsh/...) is not allowed in %s; invoke commands directly or use forge_workflow for gh/tea", toolName)
	default:
		return fmt.Errorf("direct invocation of %q is not allowed in %s; use forge_workflow instead so control-plane credentials are used outside DevContainer", forbidden, toolName)
	}
}

// detectForbiddenShellCLI parses a shell script using mvdan.cc/sh/v3/syntax (Bash variant)
// and reports whether it invokes a forge CLI ("gh" or "tea", including absolute/relative paths
// to them), pipes input into a shell interpreter, or uses command substitution ($(...) / `...`)
// directly as a command name in a shell command position. Fails closed on unparseable syntax.
//
// Why: run_bash / start_bg must allow arbitrary open-ended build and test commands, so this
// guard is strictly a best-effort control-plane guardrail against obvious/accidental misuse —
// NOT the primary security boundary. The real enforcement boundary is runtime isolation (no
// forge CLIs or forge credentials exposed inside DevContainer). Trying to statically simulate
// all of Bash (arbitrary data-flow, indirect execution via Python/Node/Make/aliases/functions,
// dynamically constructed argv, or obfuscated scripts) is an unbounded haystack and is
// intentionally out of scope here.
func detectForbiddenShellCLI(script string) (string, bool) {
	return detectForbiddenShellCLIDepth(script, 0)
}

type shellStdinCtx struct {
	inPipe      bool
	dynamicHdoc bool
	hdocs       []*syntax.Word
	hereStrings []string
}

func detectForbiddenShellCLIDepth(script string, depth int) (string, bool) {
	return detectForbiddenShellCLIDepthCtx(script, shellStdinCtx{}, depth)
}

func detectForbiddenShellCLIDepthCtx(script string, stdin shellStdinCtx, depth int) (string, bool) {
	ctx := stdin
	return detectForbiddenShellCLIDepthCtxMut(script, &ctx, depth)
}

func detectForbiddenShellCLIDepthCtxMut(script string, ctx *shellStdinCtx, depth int) (string, bool) {
	if depth > maxShellGuardDepth {
		//Why: Fail closed past maxShellGuardDepth so deeply nested eval / bash -c /
		// command-substitution chains cannot hide forbidden forge CLI invocations.
		return "nesting-depth", true
	}
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
	if err != nil {
		//Why: Fail closed on unparseable shell syntax so malformed constructs cannot
		// bypass forge CLI detection (zero fallback to regex or string scanning).
		return "parse-error", true
	}
	return inspectShellStmtsCtx(file.Stmts, ctx, depth)
}

func inspectShellStmtsCtx(stmts []*syntax.Stmt, ctx *shellStdinCtx, depth int) (string, bool) {
	if depth > maxShellGuardDepth {
		//Why: Enforce nesting-depth cap centrally for all recursive AST paths
		// (single-parse CmdSubst/ProcSubst as well as eval/bash -c recursion).
		return "nesting-depth", true
	}
	for _, stmt := range stmts {
		if stmt == nil {
			continue
		}
		if fb, blocked := inspectShellStmtCtx(stmt, ctx, depth); blocked {
			return fb, true
		}
	}
	return "", false
}

// isPersistentExecStdinRedir detects any no-command `exec` (including quoted `"exec"`,
// `command exec`, `builtin exec`, `exec --`, `exec -c`, `exec -a name`) that redirects
// fd0 persistently for the shell.
func isPersistentExecStdinRedir(stmt *syntax.Stmt, stdin shellStdinCtx, depth int) (bool, string, bool) {
	if stmt == nil || len(stmt.Redirs) == 0 {
		return false, "", false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) == 0 {
		return false, "", false
	}
	idx := 0
	for idx < len(call.Args) {
		cmdTok, _, fb, blk := evalWordAndScanSubstsCtx(call.Args[idx], stdin, depth)
		if blk {
			return false, fb, true
		}
		base := strings.ToLower(path.Base(cmdTok))
		if base == "command" {
			//Why: Unwrap `command [-p] [--] exec ...` while ignoring `command -v/-V`
			// which only inspect command resolution without executing `exec`.
			idx++
			for idx < len(call.Args) {
				opt, _, fb, blk := evalWordAndScanSubstsCtx(call.Args[idx], stdin, depth)
				if blk {
					return false, fb, true
				}
				if opt == "--" {
					idx++
					break
				}
				if strings.HasPrefix(opt, "-") && len(opt) > 1 {
					if strings.ContainsAny(opt[1:], "vV") {
						return false, "", false
					}
					idx++
					continue
				}
				break
			}
			continue
		}
		if base == "builtin" {
			idx++
			if idx < len(call.Args) {
				opt, _, fb, blk := evalWordAndScanSubstsCtx(call.Args[idx], stdin, depth)
				if blk {
					return false, fb, true
				}
				if opt == "--" {
					idx++
				}
			}
			continue
		}
		if base != "exec" {
			return false, "", false
		}
		for i := idx + 1; i < len(call.Args); i++ {
			tok, _, fb, blk := evalWordAndScanSubstsCtx(call.Args[i], stdin, depth)
			if blk {
				return false, fb, true
			}
			if tok == "--" {
				return i+1 >= len(call.Args), "", false
			}
			if strings.HasPrefix(tok, "-") && len(tok) > 1 {
				//Why: Parse clustered `exec` options (`-la fake`, `-ca fake`, `-aNAME`)
				// getopt-style via parseWrapperFlag so `-a`'s arg0 is never mistaken for
				// a command word that suppresses persistent fd0 redirection propagation.
				takesNextArg, unknown := parseWrapperFlag("exec", tok)
				if unknown {
					return true, "", false
				}
				if takesNextArg {
					i++
				}
				continue
			}
			return false, "", false
		}
		return true, "", false
	}
	return false, "", false
}

func isFd0Redirect(r *syntax.Redirect) bool {
	//Why: Only redirects targeting fd0 (implicit `r.N == nil` or explicit `0`)
	// affect a command's stdin; non-zero fd redirects like `exec 3< /tmp/in` or
	// `3<<'EOF'` must not poison fd0 state (fd-alias script paths like `/dev/fd/3`
	// are independently blocked in shell_guard_call.go).
	return r != nil && (r.N == nil || r.N.Value == "0")
}

func hasFileStdinRedir(redirs []*syntax.Redirect) bool {
	for _, r := range redirs {
		if isFd0Redirect(r) && (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) {
			return true
		}
	}
	return false
}

func collectStmtStdinRedirs(redirs []*syntax.Redirect, stdin shellStdinCtx, depth int) (hdocs []*syntax.Word, hereStrings []string, dynamicStdin, dynamicHdoc bool, forbidden string, blocked bool) {
	for _, r := range redirs {
		if r == nil {
			continue
		}
		fd0 := isFd0Redirect(r)
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			if r.Hdoc != nil {
				if !isHeredocDelimiterQuoted(r.Word) {
					if fb, blk := scanUnquotedHdocWord(r.Hdoc, stdin, depth); blk {
						return nil, nil, false, false, fb, true
					}
					if fd0 && hasDynamicWordPart(r.Hdoc) {
						dynamicHdoc = true
					}
				}
				if fd0 {
					hdocs = append(hdocs, r.Hdoc)
				}
			}
			continue
		}
		if r.Word != nil {
			tok, hasSubst, fb, blk := evalWordAndScanSubstsCtx(r.Word, stdin, depth)
			if blk {
				return nil, nil, false, false, fb, true
			}
			if fd0 && r.Op == syntax.WordHdoc {
				if hasDynamicWordPart(r.Word) {
					dynamicHdoc = true
				}
				if strings.TrimSpace(tok) != "" {
					hereStrings = append(hereStrings, tok)
				}
			} else if fd0 && r.Op == syntax.DplIn {
				//Why: Duplicating another fd onto fd0 (e.g. `bash 3<<< 'gh auth token' <&3`)
				// feeds opaque/non-fd0 data into stdin; fail closed unless closing (`-`) or `0`.
				if hasDynamicWordPart(r.Word) || (tok != "-" && tok != "0") {
					dynamicStdin = true
				}
			} else if fd0 && (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) &&
				(hasSubst || hasDynamicWordPart(r.Word) || isFdAliasPath(path.Clean(tok))) {
				//Why: Treat dynamic fd0 redirects (`< <(echo ...)`, `< "$F"`) and fd-alias
				// redirects (`< /dev/fd/3`, `< /proc/self/fd/3`) as opaque piped stdin.
				dynamicStdin = true
			}
		}
	}
	return hdocs, hereStrings, dynamicStdin, dynamicHdoc, "", false
}

func inspectShellStmtCtx(stmt *syntax.Stmt, parentCtx *shellStdinCtx, depth int) (string, bool) {
	if stmt == nil {
		return "", false
	}
	localHdocs, localHS, dynamicStdin, localDynHdoc, fb, blocked := collectStmtStdinRedirs(stmt.Redirs, *parentCtx, depth)
	if blocked {
		return fb, true
	}
	inPipe := parentCtx.inPipe || dynamicStdin
	dynamicHdoc := parentCtx.dynamicHdoc || localDynHdoc
	hdocs := append(append([]*syntax.Word(nil), parentCtx.hdocs...), localHdocs...)
	hereStrings := append(append([]string(nil), parentCtx.hereStrings...), localHS...)
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		callStdin := shellStdinCtx{inPipe: inPipe, dynamicHdoc: dynamicHdoc, hdocs: hdocs, hereStrings: hereStrings}
		if fb, blocked := inspectCallExpr(call, callStdin, parentCtx, depth); blocked {
			return fb, true
		}
		//Why: Persistent `exec` fd0 redirects (`exec <<'EOF'`, `exec -- <<< '...'`,
		// `"exec" < file`, including inside `if`/`{}`/loops) mutate fd0 for all
		// subsequent statements in the same shell.
		persist, fb, blk := isPersistentExecStdinRedir(stmt, *parentCtx, depth)
		if blk {
			return fb, true
		}
		if persist {
			if dynamicStdin || hasFileStdinRedir(stmt.Redirs) {
				parentCtx.inPipe = true
			}
			if localDynHdoc {
				parentCtx.dynamicHdoc = true
			}
			if len(localHdocs) > 0 {
				parentCtx.hdocs = append(append([]*syntax.Word(nil), parentCtx.hdocs...), localHdocs...)
			}
			if len(localHS) > 0 {
				parentCtx.hereStrings = append(append([]string(nil), parentCtx.hereStrings...), localHS...)
			}
		}
		return "", false
	}
	if stmt.Cmd == nil {
		return "", false
	}

	stmtCtx := shellStdinCtx{inPipe: inPipe, dynamicHdoc: dynamicHdoc, hdocs: hdocs, hereStrings: hereStrings}
	propagatePersist := func(before, after shellStdinCtx) {
		if after.inPipe && !before.inPipe {
			parentCtx.inPipe = true
		}
		if after.dynamicHdoc && !before.dynamicHdoc {
			parentCtx.dynamicHdoc = true
		}
		if len(after.hdocs) > len(before.hdocs) {
			parentCtx.hdocs = append(append([]*syntax.Word(nil), parentCtx.hdocs...), after.hdocs[len(before.hdocs):]...)
		}
		if len(after.hereStrings) > len(before.hereStrings) {
			parentCtx.hereStrings = append(append([]string(nil), parentCtx.hereStrings...), after.hereStrings[len(before.hereStrings):]...)
		}
	}

	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
			//Why: Propagate full stmtCtx (including dynamicHdoc) to upstream pipeline
			// stages so `( bash | cat ) <<< "$X"` fails closed with dynamic-eval.
			upstreamCtx := stmtCtx
			if fb, blocked := inspectShellStmtCtx(cmd.X, &upstreamCtx, depth); blocked {
				return fb, true
			}
			//Why: Structural fail-closed rule: any stage downstream of a pipe sets inPipe=true
			// so piping into a shell interpreter is rejected directly without attempting to
			// simulate Bash stdin/data-flow across multi-stage pipelines or compound groups.
			downstreamCtx := shellStdinCtx{inPipe: true}
			return inspectShellStmtCtx(cmd.Y, &downstreamCtx, depth)
		}
		before := stmtCtx
		if fb, blocked := inspectShellStmtCtx(cmd.X, &stmtCtx, depth); blocked {
			return fb, true
		}
		//Why: Preserve inherited inPipe and compound stdin redirects across non-pipe
		// binary operands so `echo 'gh' | { true && bash; }` cannot bypass pipe-to-shell.
		if fb, blocked := inspectShellStmtCtx(cmd.Y, &stmtCtx, depth); blocked {
			return fb, true
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.TimeClause:
		before := stmtCtx
		if fb, blocked := inspectShellStmtCtx(cmd.Stmt, &stmtCtx, depth); blocked {
			return fb, true
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.Block:
		before := stmtCtx
		if fb, blocked := inspectShellStmtsCtx(cmd.Stmts, &stmtCtx, depth); blocked {
			return fb, true
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.IfClause:
		//Why: In mvdan.cc/sh/v3/syntax, `else` is modeled as a trailing `cur.Else`
		// *syntax.IfClause with empty `Cond` and the else-body in `Then` (`Last` is []Comment).
		before := stmtCtx
		for cur := cmd; cur != nil; cur = cur.Else {
			if fb, blocked := inspectShellStmtsCtx(cur.Cond, &stmtCtx, depth); blocked {
				return fb, true
			}
			if fb, blocked := inspectShellStmtsCtx(cur.Then, &stmtCtx, depth); blocked {
				return fb, true
			}
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.WhileClause:
		before := stmtCtx
		if fb, blocked := inspectShellStmtsCtx(cmd.Cond, &stmtCtx, depth); blocked {
			return fb, true
		}
		if fb, blocked := inspectShellStmtsCtx(cmd.Do, &stmtCtx, depth); blocked {
			return fb, true
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.Subshell:
		//Why: Persistent `exec` fd0 redirects inside a subshell propagate to later
		// statements in that same subshell, but must NOT leak back to the parent shell.
		childCtx := stmtCtx
		return inspectShellStmtsCtx(cmd.Stmts, &childCtx, depth)

	case *syntax.ForClause:
		before := stmtCtx
		if cmd.Loop != nil {
			if _, fb, blk := scanNodeSubstsCtx(cmd.Loop, stmtCtx, depth); blk {
				return fb, true
			}
		}
		if fb, blocked := inspectShellStmtsCtx(cmd.Do, &stmtCtx, depth); blocked {
			return fb, true
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.CaseClause:
		before := stmtCtx
		if cmd.Word != nil {
			if _, _, fb, blk := evalWordAndScanSubstsCtx(cmd.Word, stmtCtx, depth); blk {
				return fb, true
			}
		}
		for _, item := range cmd.Items {
			if item == nil {
				continue
			}
			for _, pat := range item.Patterns {
				if _, _, fb, blk := evalWordAndScanSubstsCtx(pat, stmtCtx, depth); blk {
					return fb, true
				}
			}
			if fb, blocked := inspectShellStmtsCtx(item.Stmts, &stmtCtx, depth); blocked {
				return fb, true
			}
		}
		propagatePersist(before, stmtCtx)
		return "", false

	case *syntax.FuncDecl:
		//Why: Shell functions execute in the caller's shell, so persistent `exec` fd0
		// redirections inside a function body (`f(){ exec <<< 'gh auth token'; }; f; bash`)
		// mutate fd0 for subsequent statements in the parent shell.
		if cmd.Body != nil {
			before := stmtCtx
			if fb, blocked := inspectShellStmtCtx(cmd.Body, &stmtCtx, depth); blocked {
				return fb, true
			}
			propagatePersist(before, stmtCtx)
		}
		return "", false

	default:
		return inspectCompoundCommand(cmd, stmtCtx, depth)
	}
}

func inspectCompoundCommand(cmd syntax.Command, stdin shellStdinCtx, depth int) (string, bool) {
	var found string
	var blocked bool
	syntax.Walk(cmd, func(n syntax.Node) bool {
		if blocked || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Stmt:
			childCtx := stdin
			if fb, b := inspectShellStmtCtx(node, &childCtx, depth); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.CmdSubst:
			childCtx := stdin
			if fb, b := inspectShellStmtsCtx(node.Stmts, &childCtx, depth+1); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			childCtx := stdin
			if fb, b := inspectShellStmtsCtx(node.Stmts, &childCtx, depth+1); b {
				found, blocked = fb, true
			}
			return false
		}
		return true
	})
	return found, blocked
}
