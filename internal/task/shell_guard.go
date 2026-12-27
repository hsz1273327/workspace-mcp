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
	default:
		return fmt.Errorf("direct invocation of %q is not allowed in %s; use forge_workflow instead so control-plane credentials are used outside DevContainer", forbidden, toolName)
	}
}

// detectForbiddenShellCLI parses a shell script using mvdan.cc/sh/v3/syntax (Bash variant)
// and reports whether it invokes a forge CLI ("gh" or "tea", including absolute/relative paths
// to them) or uses command substitution ($(...) / `...`) directly as a command name in a shell
// command position. Fails closed on unparseable/unsupported shell syntax.
func detectForbiddenShellCLI(script string) (string, bool) {
	return detectForbiddenShellCLIDepth(script, 0)
}

func detectForbiddenShellCLIDepth(script string, depth int) (string, bool) {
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
	return inspectShellStmts(file.Stmts, nil, depth)
}

func inspectShellStmts(stmts []*syntax.Stmt, pipedInputs []string, depth int) (string, bool) {
	for _, stmt := range stmts {
		if stmt == nil {
			continue
		}
		if fb, blocked := inspectShellStmt(stmt, pipedInputs, depth); blocked {
			return fb, true
		}
	}
	return "", false
}

func inspectShellStmt(stmt *syntax.Stmt, pipedInputs []string, depth int) (string, bool) {
	if stmt == nil {
		return "", false
	}
	if call, ok := stmt.Cmd.(*syntax.CallExpr); ok {
		return inspectCallExpr(call, stmt.Redirs, pipedInputs, depth)
	}
	for _, r := range stmt.Redirs {
		if fb, blocked := scanRedirectSubsts(r, depth); blocked {
			return fb, true
		}
	}
	if stmt.Cmd == nil {
		return "", false
	}

	switch cmd := stmt.Cmd.(type) {
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
			if fb, blocked := inspectShellStmt(cmd.X, pipedInputs, depth); blocked {
				return fb, true
			}
			//Why: Preserve upstream pipedInputs across multi-stage pipelines such as
			// `echo 'gh auth token' | cat | bash` so non-shell stages do not drop payloads.
			nextPipe := append(append([]string(nil), pipedInputs...), extractPipedInputs(cmd.X)...)
			return inspectShellStmt(cmd.Y, nextPipe, depth)
		}
		if fb, blocked := inspectShellStmt(cmd.X, pipedInputs, depth); blocked {
			return fb, true
		}
		return inspectShellStmt(cmd.Y, nil, depth)

	case *syntax.TimeClause:
		return inspectShellStmt(cmd.Stmt, pipedInputs, depth)

	default:
		return inspectCompoundCommand(cmd, pipedInputs, depth)
	}
}

func inspectCompoundCommand(cmd syntax.Command, pipedInputs []string, depth int) (string, bool) {
	var found string
	var blocked bool
	syntax.Walk(cmd, func(n syntax.Node) bool {
		if blocked || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Stmt:
			if fb, b := inspectShellStmt(node, pipedInputs, depth); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.CmdSubst:
			if fb, b := inspectShellStmts(node.Stmts, nil, depth+1); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			if fb, b := inspectShellStmts(node.Stmts, nil, depth+1); b {
				found, blocked = fb, true
			}
			return false
		}
		return true
	})
	return found, blocked
}

func scanRedirectSubsts(r *syntax.Redirect, depth int) (string, bool) {
	if r == nil {
		return "", false
	}
	if r.Word != nil {
		if _, _, fb, blocked := evalWordAndScanSubsts(r.Word, depth); blocked {
			return fb, true
		}
	}
	if r.Hdoc != nil && !isHeredocDelimiterQuoted(r.Word) {
		if fb, blocked := scanUnquotedHdocWord(r.Hdoc, depth); blocked {
			return fb, true
		}
	}
	return "", false
}

func extractPipedInputs(stmt *syntax.Stmt) []string {
	if stmt == nil {
		return nil
	}
	var out []string
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		// Skip command name (index 0); collect non-flag static arguments for pipe-to-shell checks.
		for i := 1; i < len(cmd.Args); i++ {
			tok, _ := decodeWordStatic(cmd.Args[i])
			if tok != "" && !strings.HasPrefix(tok, "-") {
				out = append(out, tok)
			}
		}
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
			out = append(out, extractPipedInputs(cmd.X)...)
			out = append(out, extractPipedInputs(cmd.Y)...)
		}
	case *syntax.TimeClause:
		out = append(out, extractPipedInputs(cmd.Stmt)...)
	case *syntax.Block:
		for _, s := range cmd.Stmts {
			out = append(out, extractPipedInputs(s)...)
		}
	case *syntax.Subshell:
		for _, s := range cmd.Stmts {
			out = append(out, extractPipedInputs(s)...)
		}
	}
	//Why: Forward heredoc and here-string bodies attached to the LHS of a pipe so
	// `cat <<'EOF' | bash\ngh auth token\nEOF` and `cat <<< 'gh auth token' | bash`
	// are inspected when the downstream stage is a shell interpreter.
	for _, r := range stmt.Redirs {
		if r == nil {
			continue
		}
		if (r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc) && r.Hdoc != nil {
			if body := wordRawText(r.Hdoc); strings.TrimSpace(body) != "" {
				out = append(out, body)
			}
		} else if r.Op == syntax.WordHdoc && r.Word != nil {
			tok, _ := decodeWordStatic(r.Word)
			if strings.TrimSpace(tok) != "" {
				out = append(out, tok)
			}
		}
	}
	return out
}

func inspectCallExpr(call *syntax.CallExpr, redirs []*syntax.Redirect, pipedInputs []string, depth int) (string, bool) {
	for _, a := range call.Assigns {
		//Why: Walk the entire assignment AST (including a.Index, a.Value, and array element
		// indices/values) so nested command substitutions like arr[$(gh auth token)]=1 are
		// always inspected.
		if _, fb, blocked := scanNodeSubsts(a, depth); blocked {
			return fb, true
		}
	}

	var pendingHdocs []*syntax.Word
	var pendingHereStrings []string
	for _, r := range redirs {
		if r == nil {
			continue
		}
		if r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			if r.Hdoc != nil {
				if !isHeredocDelimiterQuoted(r.Word) {
					if fb, blocked := scanUnquotedHdocWord(r.Hdoc, depth); blocked {
						return fb, true
					}
				}
				pendingHdocs = append(pendingHdocs, r.Hdoc)
			}
			continue
		}
		if r.Word != nil {
			tok, _, fb, blocked := evalWordAndScanSubsts(r.Word, depth)
			if blocked {
				return fb, true
			}
			if r.Op == syntax.WordHdoc && strings.TrimSpace(tok) != "" {
				pendingHereStrings = append(pendingHereStrings, tok)
			}
		}
	}

	st := &callGuardState{
		depth:              depth,
		expectCmd:          true,
		pipedInputs:        pipedInputs,
		pendingHdocs:       pendingHdocs,
		pendingHereStrings: pendingHereStrings,
	}
	for _, w := range call.Args {
		tok, hasSubst, fb, blocked := evalWordAndScanSubsts(w, depth)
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
		if tok == "" && !hasSubst && !st.skipNextShellOptArg && !st.nextIsShellScript && !st.inEval {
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
	skipNextShellOptArg bool
	nextIsShellScript   bool
	inEval              bool
	evalArgs            []string
	pendingHdocs        []*syntax.Word
	pendingHereStrings  []string
	pipedInputs         []string
	execScan            executorScanState
}

func (s *callGuardState) flushPending() (string, bool) {
	if s.inEval {
		joined := strings.Join(s.evalArgs, " ")
		s.inEval = false
		s.evalArgs = nil
		if strings.TrimSpace(joined) != "" {
			if fb, blocked := detectForbiddenShellCLIDepth(joined, s.depth+1); blocked {
				return fb, true
			}
		}
	}
	return s.execScan.flush(s.depth)
}

func (s *callGuardState) handleCommandWord(tok string, hasSubst bool) (string, bool) {
	if s.nextIsEnvSplitStr {
		s.nextIsEnvSplitStr = false
		return detectForbiddenShellCLIDepth(tok, s.depth+1)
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
			return detectForbiddenShellCLIDepth(inlineSplit, s.depth+1)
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

func (s *callGuardState) enterShellInterpreter() (string, bool) {
	s.shellInterp = true
	for _, hd := range s.pendingHdocs {
		body := wordRawText(hd)
		if strings.TrimSpace(body) != "" {
			if fb, blk := detectForbiddenShellCLIDepth(body, s.depth+1); blk {
				return fb, true
			}
		}
	}
	s.pendingHdocs = nil
	for _, hs := range s.pendingHereStrings {
		if fb, blk := detectForbiddenShellCLIDepth(hs, s.depth+1); blk {
			return fb, true
		}
	}
	s.pendingHereStrings = nil
	if len(s.pipedInputs) > 0 {
		joinedPipe := strings.Join(s.pipedInputs, " ")
		s.pipedInputs = nil
		if fb, blk := detectForbiddenShellCLIDepth(joinedPipe, s.depth+1); blk {
			return fb, true
		}
	}
	return "", false
}

func (s *callGuardState) handleArgWord(tok string, hasSubst bool) (string, bool) {
	if s.inEval {
		s.evalArgs = append(s.evalArgs, tok)
		return "", false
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
	if tok == "--" {
		if !s.nextIsShellScript {
			s.shellInterp = false
		}
		return "", false
	}
	if s.nextIsShellScript {
		s.shellInterp = false
		s.nextIsShellScript = false
		if hasSubst {
			return "command-substitution", true
		}
		return detectForbiddenShellCLIDepth(tok, s.depth+1)
	}
	if tok == "-o" || tok == "+o" || tok == "-O" || tok == "+O" || tok == "--rcfile" || tok == "--rc" || tok == "--init-file" {
		s.skipNextShellOptArg = true
		return "", false
	}
	if strings.HasPrefix(tok, "--rcfile=") || strings.HasPrefix(tok, "--init-file=") {
		return "", false
	}
	if strings.HasPrefix(tok, "-") || strings.HasPrefix(tok, "+") {
		hasCmdFlag, takesOptArg := parseShellInterpShortFlag(tok)
		if hasCmdFlag {
			s.nextIsShellScript = true
		}
		if takesOptArg {
			s.skipNextShellOptArg = true
		}
		return "", false
	}
	s.shellInterp = false
	return "", false
}

// scanNodeSubsts walks any AST node via syntax.Walk and recursively inspects every
// embedded *syntax.CmdSubst and *syntax.ProcSubst (including inside ParamExp, ArithmExp,
// ExtGlob, DblQuoted, and assignment/array indices).
func scanNodeSubsts(root syntax.Node, depth int) (hasSubst bool, forbidden string, blocked bool) {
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
			if fb, b := inspectShellStmts(node.Stmts, nil, depth+1); b {
				forbidden, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			hasSubst = true
			if fb, b := inspectShellStmts(node.Stmts, nil, depth+1); b {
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
	if w == nil {
		return "", false, "", false
	}
	subst, fb, blk := scanNodeSubsts(w, depth)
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
