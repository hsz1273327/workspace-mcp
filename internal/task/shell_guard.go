package task

import (
	"fmt"
	"path"
	"strings"

	"mvdan.cc/sh/v3/expand"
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
	hdocs       []*syntax.Word
	hereStrings []string
}

func detectForbiddenShellCLIDepth(script string, depth int) (string, bool) {
	return detectForbiddenShellCLIDepthCtx(script, shellStdinCtx{}, depth)
}

func detectForbiddenShellCLIDepthCtx(script string, stdin shellStdinCtx, depth int) (string, bool) {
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
	return inspectShellStmts(file.Stmts, stdin.inPipe, stdin.hdocs, stdin.hereStrings, depth)
}

func inspectShellStmts(stmts []*syntax.Stmt, inPipe bool, inheritHdocs []*syntax.Word, inheritHereStrings []string, depth int) (string, bool) {
	if depth > maxShellGuardDepth {
		//Why: Enforce nesting-depth cap centrally for all recursive AST paths
		// (single-parse CmdSubst/ProcSubst as well as eval/bash -c recursion).
		return "nesting-depth", true
	}
	curPipe := inPipe
	curHdocs := inheritHdocs
	curHS := inheritHereStrings
	for _, stmt := range stmts {
		if stmt == nil {
			continue
		}
		if fb, blocked := inspectShellStmt(stmt, curPipe, curHdocs, curHS, depth); blocked {
			return fb, true
		}
		//Why: `exec <<'EOF' ...` / `exec <<< '...'` / `exec < file` with no command operand
		// persistently redirects fd0 for all subsequent statements in the shell.
		if isPersistentExecStdinRedir(stmt) {
			localHdocs, localHS, dynStdin, fb, blk := collectStmtStdinRedirs(stmt.Redirs, shellStdinCtx{
				inPipe:      curPipe,
				hdocs:       curHdocs,
				hereStrings: curHS,
			}, depth)
			if blk {
				return fb, true
			}
			if dynStdin || hasFileStdinRedir(stmt.Redirs) {
				curPipe = true
			}
			if len(localHdocs) > 0 {
				curHdocs = append(append([]*syntax.Word(nil), curHdocs...), localHdocs...)
			}
			if len(localHS) > 0 {
				curHS = append(append([]string(nil), curHS...), localHS...)
			}
		}
	}
	return "", false
}

func isPersistentExecStdinRedir(stmt *syntax.Stmt) bool {
	if stmt == nil || len(stmt.Redirs) == 0 {
		return false
	}
	call, ok := stmt.Cmd.(*syntax.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	return strings.ToLower(path.Base(call.Args[0].Lit())) == "exec"
}

func hasFileStdinRedir(redirs []*syntax.Redirect) bool {
	for _, r := range redirs {
		if r != nil && (r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut) {
			return true
		}
	}
	return false
}

func collectStmtStdinRedirs(redirs []*syntax.Redirect, stdin shellStdinCtx, depth int) (hdocs []*syntax.Word, hereStrings []string, dynamicStdin bool, forbidden string, blocked bool) {
	for _, r := range redirs {
		if r == nil {
			continue
		}
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			if r.Hdoc != nil {
				if !isHeredocDelimiterQuoted(r.Word) {
					if fb, blk := scanUnquotedHdocWord(r.Hdoc, depth); blk {
						return nil, nil, false, fb, true
					}
				}
				hdocs = append(hdocs, r.Hdoc)
			}
			continue
		}
		if r.Word != nil {
			tok, hasSubst, fb, blk := evalWordAndScanSubstsCtx(r.Word, stdin, depth)
			if blk {
				return nil, nil, false, fb, true
			}
			if r.Op == syntax.WordHdoc && strings.TrimSpace(tok) != "" {
				hereStrings = append(hereStrings, tok)
			} else if r.Op == syntax.RdrIn && hasSubst {
				//Why: Treat dynamic stdin redirects (e.g. `bash < <(echo 'gh auth token')`)
				// as piped stdin so shell interpreters fail closed structurally.
				dynamicStdin = true
			}
		}
	}
	return hdocs, hereStrings, dynamicStdin, "", false
}

func inspectShellStmt(stmt *syntax.Stmt, inPipe bool, inheritHdocs []*syntax.Word, inheritHereStrings []string, depth int) (string, bool) {
	if stmt == nil {
		return "", false
	}
	inheritCtx := shellStdinCtx{inPipe: inPipe, hdocs: inheritHdocs, hereStrings: inheritHereStrings}
	localHdocs, localHS, dynamicStdin, fb, blocked := collectStmtStdinRedirs(stmt.Redirs, inheritCtx, depth)
	if blocked {
		return fb, true
	}
	inPipe = inPipe || dynamicStdin
	hdocs := append(append([]*syntax.Word(nil), inheritHdocs...), localHdocs...)
	hereStrings := append(append([]string(nil), inheritHereStrings...), localHS...)
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		return inspectCallExpr(call, inPipe, hdocs, hereStrings, depth)
	}
	if stmt.Cmd == nil {
		return "", false
	}

	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
			if fb, blocked := inspectShellStmt(cmd.X, inPipe, hdocs, hereStrings, depth); blocked {
				return fb, true
			}
			//Why: Structural fail-closed rule: any stage downstream of a pipe sets inPipe=true
			// so piping into a shell interpreter is rejected directly without attempting to
			// simulate Bash stdin/data-flow across multi-stage pipelines or compound groups.
			return inspectShellStmt(cmd.Y, true, nil, nil, depth)
		}
		if fb, blocked := inspectShellStmt(cmd.X, inPipe, hdocs, hereStrings, depth); blocked {
			return fb, true
		}
		//Why: Preserve inherited inPipe and compound stdin redirects across non-pipe
		// binary operands so `echo 'gh' | { true && bash; }` cannot bypass pipe-to-shell.
		return inspectShellStmt(cmd.Y, inPipe, hdocs, hereStrings, depth)

	case *syntax.TimeClause:
		return inspectShellStmt(cmd.Stmt, inPipe, hdocs, hereStrings, depth)

	default:
		return inspectCompoundCommand(cmd, inPipe, hdocs, hereStrings, depth)
	}
}

func inspectCompoundCommand(cmd syntax.Command, inPipe bool, hdocs []*syntax.Word, hereStrings []string, depth int) (string, bool) {
	var found string
	var blocked bool
	syntax.Walk(cmd, func(n syntax.Node) bool {
		if blocked || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Stmt:
			if fb, b := inspectShellStmt(node, inPipe, hdocs, hereStrings, depth); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.CmdSubst:
			if fb, b := inspectShellStmts(node.Stmts, inPipe, hdocs, hereStrings, depth+1); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			if fb, b := inspectShellStmts(node.Stmts, inPipe, hdocs, hereStrings, depth+1); b {
				found, blocked = fb, true
			}
			return false
		}
		return true
	})
	return found, blocked
}

func inspectCallExpr(call *syntax.CallExpr, inPipe bool, pendingHdocs []*syntax.Word, pendingHereStrings []string, depth int) (string, bool) {
	stdin := shellStdinCtx{inPipe: inPipe, hdocs: pendingHdocs, hereStrings: pendingHereStrings}
	for _, a := range call.Assigns {
		//Why: Walk the entire assignment AST (including a.Index, a.Value, and array element
		// indices/values) so nested command substitutions like arr[$(gh auth token)]=1 are
		// always inspected.
		if _, fb, blocked := scanNodeSubstsCtx(a, stdin, depth); blocked {
			return fb, true
		}
	}

	st := &callGuardState{
		depth:              depth,
		expectCmd:          true,
		inPipe:             inPipe,
		pendingHdocs:       pendingHdocs,
		pendingHereStrings: pendingHereStrings,
		execScan:           executorScanState{stdin: stdin},
	}
	for _, w := range call.Args {
		tok, hasSubst, fb, blocked := evalWordAndScanSubstsCtx(w, stdin, depth)
		if blocked {
			return fb, true
		}
		if st.expectCmd {
			//Why: Do not skip empty decoded words while wrapper option state expects an
			// argument (e.g. `sudo -p '' gh auth token` or `env -u '' gh auth status`);
			// otherwise the following command token is swallowed as the option value.
			if tok == "" && !hasSubst && !st.skipNextWrapperArg && !st.nextIsEnvSplitStr && st.skipPositionalArgs == 0 {
				continue
			}
			if fb, blk := st.handleCommandWord(tok, hasSubst); blk {
				return fb, true
			}
			continue
		}
		if tok == "" && !hasSubst && !st.skipNextShellOptArg && !st.shellCmdFlag && !st.inEval && !st.inEnvSplit && !st.execScan.inFindExec {
			continue
		}
		if fb, blk := st.handleArgWord(tok, hasSubst); blk {
			return fb, true
		}
	}
	return st.flushPending()
}

type callGuardState struct {
	depth               int
	expectCmd           bool
	wrapperCmd          string
	skipNextWrapperArg  bool
	nextIsEnvSplitStr   bool
	skipPositionalArgs  int
	shellInterp         bool
	shellReadsStdin     bool
	shellForceStdin     bool
	shellFlagsDone      bool
	skipNextShellOptArg bool
	shellCmdFlag        bool
	inEval              bool
	evalArgs            []string
	inSource            bool
	sourceConsumedArg   bool
	inEnvSplit          bool
	envSplitStr         string
	envSplitTail        []string
	pendingHdocs        []*syntax.Word
	pendingHereStrings  []string
	inPipe              bool
	execScan            executorScanState
}

func (s *callGuardState) stdinCtx() shellStdinCtx {
	return shellStdinCtx{inPipe: s.inPipe, hdocs: s.pendingHdocs, hereStrings: s.pendingHereStrings}
}

func (s *callGuardState) flushPending() (string, bool) {
	if s.inEnvSplit {
		//Why: Reconstruct the full command produced by `env -S` / `--split-string` by
		// appending all remaining argv tokens (shell-quoted) so splits like
		// `env -S 'bash -c' 'gh auth token'` are inspected as one invocation.
		var b strings.Builder
		b.WriteString(s.envSplitStr)
		for _, arg := range s.envSplitTail {
			q, err := syntax.Quote(arg, syntax.LangBash)
			if err != nil {
				return "parse-error", true
			}
			b.WriteByte(' ')
			b.WriteString(q)
		}
		s.inEnvSplit = false
		s.envSplitStr = ""
		s.envSplitTail = nil
		if fb, blocked := detectForbiddenShellCLIDepthCtx(b.String(), s.stdinCtx(), s.depth+1); blocked {
			return fb, true
		}
	}
	if s.inEval {
		joined := strings.Join(s.evalArgs, " ")
		s.inEval = false
		s.evalArgs = nil
		if strings.TrimSpace(joined) != "" {
			if fb, blocked := detectForbiddenShellCLIDepthCtx(joined, s.stdinCtx(), s.depth+1); blocked {
				return fb, true
			}
		}
	}
	if s.shellReadsStdin {
		//Why: Defer scanning heredoc/here-string stdin scripts until arguments are parsed
		// so `bash -c 'cat' <<< 'gh auth token'` and `bash scripts/build.sh <<'EOF'`
		// (which do not execute stdin as a shell script) are not falsely rejected.
		for _, hd := range s.pendingHdocs {
			body := wordRawText(hd)
			if strings.TrimSpace(body) != "" {
				if fb, blk := detectForbiddenShellCLIDepth(body, s.depth+1); blk {
					return fb, true
				}
			}
		}
		for _, hs := range s.pendingHereStrings {
			if fb, blk := detectForbiddenShellCLIDepth(hs, s.depth+1); blk {
				return fb, true
			}
		}
	}
	return s.execScan.flush(s.depth)
}

func (s *callGuardState) handleCommandWord(tok string, hasSubst bool) (string, bool) {
	if s.nextIsEnvSplitStr {
		s.nextIsEnvSplitStr = false
		if hasSubst {
			return "command-substitution", true
		}
		s.inEnvSplit = true
		s.envSplitStr = tok
		s.expectCmd = false
		return "", false
	}
	if s.skipNextWrapperArg {
		s.skipNextWrapperArg = false
		return "", false
	}
	if isShellEnvAssignment(tok) {
		return "", false
	}
	if hasSubst {
		return "command-substitution", true
	}
	if s.wrapperCmd != "" && strings.HasPrefix(tok, "-") {
		return s.handleWrapperFlag(tok)
	}
	if s.skipPositionalArgs > 0 {
		s.skipPositionalArgs--
		return "", false
	}
	if prefix, ok := matchShellCommandPrefix(tok); ok {
		s.wrapperCmd = prefix
		if prefix == "timeout" {
			s.skipPositionalArgs = 1
		}
		return "", false
	}
	s.wrapperCmd = ""
	if forbiddenCLI, ok := matchForbiddenForgeCLI(tok); ok {
		return forbiddenCLI, true
	}
	baseCmd := path.Base(tok)
	switch {
	case baseCmd == "eval":
		s.inEval = true
	case baseCmd == "source" || baseCmd == ".":
		s.inSource = true
	case isShellInterpreter(baseCmd):
		if fb, blk := s.enterShellInterpreter(); blk {
			return fb, true
		}
	default:
		s.execScan.enterCommand(baseCmd)
	}
	s.expectCmd = false
	return "", false
}

func (s *callGuardState) handleWrapperFlag(tok string) (string, bool) {
	if tok == "--" {
		s.wrapperCmd = ""
		return "", false
	}
	if s.wrapperCmd == "env" {
		inlineSplit, expectSplitNext, expectOtherNext := parseEnvWrapperFlag(tok)
		if inlineSplit != "" {
			s.inEnvSplit = true
			s.envSplitStr = inlineSplit
			s.expectCmd = false
			return "", false
		}
		if expectSplitNext {
			s.nextIsEnvSplitStr = true
		} else if expectOtherNext {
			s.skipNextWrapperArg = true
		}
		return "", false
	}
	if wrapperOptionTakesArg(s.wrapperCmd, tok) {
		s.skipNextWrapperArg = true
	}
	return "", false
}

func (s *callGuardState) handleSourceArg(tok string, hasSubst bool) (string, bool) {
	if s.sourceConsumedArg {
		return "", false
	}
	if tok == "--" {
		return "", false
	}
	s.sourceConsumedArg = true
	if hasSubst {
		//Why: Fail closed on `source <(cmd)` / `. <(cmd)` process substitutions so
		// dynamically generated scripts cannot bypass forbidden CLI detection.
		return "command-substitution", true
	}
	switch path.Clean(tok) {
	case "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		//Why: Fail closed unconditionally on sourcing stdin paths so persistent fd0
		// redirections (e.g. `exec <<'EOF'...; source /dev/stdin`) cannot bypass scanning.
		return "source-stdin", true
	}
	return "", false
}

func (s *callGuardState) enterShellInterpreter() (string, bool) {
	s.shellInterp = true
	s.shellReadsStdin = true
	if s.inPipe {
		//Why: Block any shell interpreter receiving piped stdin structurally instead of
		// guessing whether arbitrary upstream stages emit forbidden forge CLI commands.
		return "pipe-to-shell", true
	}
	return "", false
}

func (s *callGuardState) handleArgWord(tok string, hasSubst bool) (string, bool) {
	if s.inEnvSplit {
		s.envSplitTail = append(s.envSplitTail, tok)
		return "", false
	}
	if s.inEval {
		s.evalArgs = append(s.evalArgs, tok)
		return "", false
	}
	if s.inSource {
		return s.handleSourceArg(tok, hasSubst)
	}
	if fb, blocked := s.execScan.consumeArg(tok, hasSubst, s.depth); blocked {
		return fb, true
	}
	if s.shellInterp {
		return s.handleShellInterpArg(tok, hasSubst)
	}
	return "", false
}

func (s *callGuardState) handleShellInterpArg(tok string, hasSubst bool) (string, bool) {
	if s.skipNextShellOptArg {
		s.skipNextShellOptArg = false
		return "", false
	}
	if !s.shellFlagsDone && tok == "--" {
		s.shellFlagsDone = true
		//Why: `bash --` with no script operand still reads commands from stdin, so keep
		// shellReadsStdin true until an actual script operand or -c payload is seen.
		return "", false
	}
	if !s.shellFlagsDone {
		if tok == "-o" || tok == "+o" || tok == "-O" || tok == "+O" || tok == "--rcfile" || tok == "--rc" || tok == "--init-file" {
			s.skipNextShellOptArg = true
			return "", false
		}
		if strings.HasPrefix(tok, "--rcfile=") || strings.HasPrefix(tok, "--init-file=") {
			return "", false
		}
		if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+") {
			hasCmdFlag, takesOptArg := parseShellInterpShortFlag(tok)
			if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 's') {
				s.shellForceStdin = true
			}
			if hasCmdFlag {
				s.shellCmdFlag = true
			}
			if takesOptArg {
				s.skipNextShellOptArg = true
			}
			return "", false
		}
	}
	if s.shellCmdFlag {
		//Why: POSIX/Bash allow additional options between `-c` and command_string
		// (e.g. `bash -c -e 'gh auth token'` or `bash -c -o pipefail 'gh auth token'`),
		// so consume the first non-option operand as the `-c` script payload.
		s.shellInterp = false
		s.shellReadsStdin = false
		s.shellCmdFlag = false
		if hasSubst {
			return "command-substitution", true
		}
		return detectForbiddenShellCLIDepthCtx(tok, s.stdinCtx(), s.depth+1)
	}
	if hasSubst {
		//Why: Fail closed on dynamic script operands such as `bash <(echo 'gh auth token')`.
		return "command-substitution", true
	}
	s.shellInterp = false
	if !s.shellForceStdin {
		s.shellReadsStdin = false
	}
	return "", false
}

func scanNodeSubstsCtx(root syntax.Node, stdin shellStdinCtx, depth int) (hasSubst bool, forbidden string, blocked bool) {
	if root == nil {
		return false, "", false
	}
	syntax.Walk(root, func(n syntax.Node) bool {
		if blocked || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.CmdSubst:
			hasSubst = true
			if fb, b := inspectShellStmts(node.Stmts, stdin.inPipe, stdin.hdocs, stdin.hereStrings, depth+1); b {
				forbidden, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			hasSubst = true
			if fb, b := inspectShellStmts(node.Stmts, stdin.inPipe, stdin.hdocs, stdin.hereStrings, depth+1); b {
				forbidden, blocked = fb, true
			}
			return false
		}
		return true
	})
	return hasSubst, forbidden, blocked
}

// evalWordAndScanSubsts recursively inspects any command/process substitutions inside w
// and decodes the remaining static word parts via mvdan.cc/sh/v3/expand.Literal.
func evalWordAndScanSubsts(w *syntax.Word, depth int) (tok string, hasSubst bool, forbidden string, blocked bool) {
	return evalWordAndScanSubstsCtx(w, shellStdinCtx{}, depth)
}

func evalWordAndScanSubstsCtx(w *syntax.Word, stdin shellStdinCtx, depth int) (tok string, hasSubst bool, forbidden string, blocked bool) {
	if w == nil {
		return "", false, "", false
	}
	subst, fb, blk := scanNodeSubstsCtx(w, stdin, depth)
	if blk {
		return "", true, fb, true
	}
	staticTok, _ := decodeWordStatic(w)
	return staticTok, subst, "", false
}

// decodeWordStatic uses mvdan.cc/sh/v3/expand.Literal to unquote a shell word
// (including Bash ANSI-C $'...' escapes, locale $"...", single/double quotes, and backslashes)
// while skipping dynamic substitutions so no code is ever executed.
func decodeWordStatic(w *syntax.Word) (string, bool) {
	if w == nil {
		return "", false
	}
	hasSubst := false
	staticParts := filterStaticWordParts(w.Parts, &hasSubst)
	if len(staticParts) == 0 {
		return "", hasSubst
	}
	//Why: Pass a fresh &expand.Config{} per call because mvdan.cc/sh/v3/expand.Literal(nil, ...)
	// mutates a shared package-level config and races under concurrent RunBash/StartBG calls.
	lit, err := expand.Literal(&expand.Config{}, &syntax.Word{Parts: staticParts})
	if err != nil {
		return wordRawText(&syntax.Word{Parts: staticParts}), hasSubst
	}
	return lit, hasSubst
}

func filterStaticWordParts(parts []syntax.WordPart, hasSubst *bool) []syntax.WordPart {
	out := make([]syntax.WordPart, 0, len(parts))
	for _, p := range parts {
		switch node := p.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			*hasSubst = true
			//Why: Preserve dynamic substitutions as opaque non-empty text so wrapper/option
			// argument accounting never collapses `sudo -u $(id -un) gh` or `-u${USER}` to empty
			// or to a bare `-u` flag.
			out = append(out, &syntax.Lit{Value: printSyntaxNode(node)})
		case *syntax.DblQuoted:
			sub := filterStaticWordParts(node.Parts, hasSubst)
			if len(sub) > 0 {
				cp := *node
				cp.Parts = sub
				out = append(out, &cp)
			}
		case *syntax.ParamExp, *syntax.ArithmExp, *syntax.ExtGlob:
			out = append(out, &syntax.Lit{Value: printSyntaxNode(node)})
		default:
			out = append(out, p)
		}
	}
	return out
}

func printSyntaxNode(n syntax.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	_ = syntax.NewPrinter().Print(&b, n)
	return b.String()
}

func wordRawText(w *syntax.Word) string {
	return printSyntaxNode(w)
}

// isHeredocDelimiterQuoted reports whether the heredoc delimiter AST word contains
// any quoting (single quotes, double quotes, ANSI-C quotes, or backslash escapes).
// In POSIX/Bash, any quoting in the delimiter suppresses expansion inside the body.
func isHeredocDelimiterQuoted(w *syntax.Word) bool {
	if w == nil {
		return false
	}
	for _, p := range w.Parts {
		switch node := p.(type) {
		case *syntax.SglQuoted, *syntax.DblQuoted:
			return true
		case *syntax.Lit:
			if strings.ContainsRune(node.Value, '\\') {
				return true
			}
		}
	}
	return false
}

// scanUnquotedHdocWord scans an unquoted heredoc body AST word for substitutions.
// For mvdan.cc/sh/v3 v3.13.1, a line-continuation split between '$' and '(' inside an
// unquoted heredoc emits two adjacent *syntax.Lit parts instead of a *syntax.CmdSubst;
// join and re-parse that boundary via the same AST parser so real Bash execution cannot
// bypass detectForbiddenShellCLI.
func scanUnquotedHdocWord(w *syntax.Word, depth int) (string, bool) {
	if _, _, fb, blocked := evalWordAndScanSubsts(w, depth); blocked {
		return fb, true
	}
	for i := 0; i+1 < len(w.Parts); i++ {
		left, okL := w.Parts[i].(*syntax.Lit)
		right, okR := w.Parts[i+1].(*syntax.Lit)
		if !okL || !okR {
			continue
		}
		if strings.HasSuffix(left.Value, "$") && strings.HasPrefix(right.Value, "(") {
			joined := "$(" + strings.TrimPrefix(right.Value, "(")
			if fb, blocked := detectForbiddenShellCLIDepth("echo "+joined, depth+1); blocked {
				return fb, true
			}
		}
	}
	return "", false
}
