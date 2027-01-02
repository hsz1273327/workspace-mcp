package task

import (
	"path"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"mvdan.cc/sh/v3/syntax"
)

const maxShellGuardDepth = 8

// formatForbiddenShellCLIError returns a clear, tool-specific error message explaining
// why detectForbiddenShellCLI rejected a script or command.
func formatForbiddenShellCLIError(toolName, forbidden string) error {
	switch forbidden {
	case "command-substitution":
		return errcode.Newf(errcode.PolicyBlocked, "dynamic command name via command substitution ($(...) or backticks) is not allowed in %s; invoke the target command directly (or use forge_workflow for gh/tea)", toolName)
	case "parse-error":
		return errcode.Newf(errcode.InvalidParams, "failed to parse shell script in %s (invalid or unsupported bash syntax); refusing to run unparseable command", toolName)
	case "pipe-to-shell":
		return errcode.Newf(errcode.PolicyBlocked, "piping input into a shell interpreter (sh/bash/zsh/...) is not allowed in %s; invoke commands directly or use forge_workflow for gh/tea", toolName)
	case "nested-shell":
		return errcode.Newf(errcode.PolicyBlocked, "nested shell execution (eval, sh/bash -c, or env -S) is not allowed in %s; run the command directly in the script instead (or use forge_workflow for gh/tea)", toolName)
	case "shell-stdin":
		return errcode.Newf(errcode.PolicyBlocked, "reading shell commands from stdin or dynamic script paths (bare sh/bash, -s, heredoc, or /dev/fd/*) is not allowed in %s; pass a literal script file path or invoke commands directly", toolName)
	case "brace-expansion":
		return errcode.Newf(errcode.PolicyBlocked, "brace expansion in command or shell-option position is not allowed in %s; write explicit commands instead", toolName)
	case "wrapper-unknown-flag":
		return errcode.Newf(errcode.PolicyBlocked, "unrecognized wrapper option flag is not allowed in %s; use standard flags or invoke the target command directly", toolName)
	case "source-dynamic":
		return errcode.Newf(errcode.PolicyBlocked, "dynamic path in source/. is not allowed in %s; pass a literal script file path", toolName)
	case "source-stdin":
		return errcode.Newf(errcode.PolicyBlocked, "sourcing from stdin or /dev/fd/* is not allowed in %s; pass a literal script file path", toolName)
	case "dynamic-eval":
		return errcode.Newf(errcode.PolicyBlocked, "dynamic script path or operand is not allowed in %s; pass a literal path or invoke commands directly", toolName)
	case "nesting-depth":
		return errcode.Newf(errcode.PolicyBlocked, "excessive command/process substitution nesting depth is not allowed in %s; simplify the script", toolName)
	default:
		return errcode.Newf(errcode.PolicyBlocked, "direct invocation of %q is not allowed in %s; use forge_workflow instead so control-plane credentials are used outside DevContainer", forbidden, toolName)
	}
}

// detectForbiddenShellCLI parses a shell script once using mvdan.cc/sh/v3/syntax (Bash
// variant) and rejects obvious misuse: direct forge CLI calls ("gh" / "tea"), command
// substitution in command position, piping into a shell interpreter, nested shell
// evaluation (eval, sh/bash -c, env -S), and shell interpreters reading from stdin.
//
// Why: run_bash / start_bg must allow arbitrary open-ended build and test commands, so this
// guard is strictly a best-effort single-layer control-plane guardrail against accidental
// misuse — NOT the primary security boundary (DevContainer isolation with zero forge CLIs
// or credentials is the real boundary). Recursive string re-parsing of eval / bash -c /
// env -S / find -exec / inline python/node/perl/ruby/awk payloads is intentionally banned.
func detectForbiddenShellCLI(script string) (string, bool) {
	file, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(script), "")
	if err != nil {
		//Why: Fail closed on unparseable shell syntax so malformed constructs cannot
		// bypass forge CLI detection (zero fallback to regex or string scanning).
		return "parse-error", true
	}
	return inspectShellStmts(file.Stmts, false, 0)
}

func inspectShellStmts(stmts []*syntax.Stmt, inPipe bool, depth int) (string, bool) {
	if depth > maxShellGuardDepth {
		//Why: Cap single-parse AST nesting depth (CmdSubst/ProcSubst) defensively.
		return "nesting-depth", true
	}
	for _, stmt := range stmts {
		if stmt == nil {
			continue
		}
		if fb, blocked := inspectShellStmt(stmt, inPipe, depth); blocked {
			return fb, true
		}
	}
	return "", false
}

func stmtHasFd0StdinInput(redirs []*syntax.Redirect) bool {
	for _, r := range redirs {
		if r == nil || (r.N != nil && r.N.Value != "0") {
			continue
		}
		switch r.Op {
		case syntax.Hdoc, syntax.DashHdoc, syntax.WordHdoc:
			return true
		case syntax.DplIn:
			if r.Word != nil {
				tok, _ := decodeWordStatic(r.Word)
				if hasDynamicWordPart(r.Word) || (tok != "-" && tok != "0") {
					return true
				}
			}
		case syntax.RdrIn, syntax.RdrInOut:
			if r.Word != nil {
				tok, hasSubst := decodeWordStatic(r.Word)
				if hasSubst || hasDynamicWordPart(r.Word) || isFdAliasPath(path.Clean(tok)) {
					return true
				}
			}
		}
	}
	return false
}

func inspectShellStmt(stmt *syntax.Stmt, inPipe bool, depth int) (string, bool) {
	if stmt == nil {
		return "", false
	}
	for _, r := range stmt.Redirs {
		if r == nil {
			continue
		}
		if r.Word != nil {
			if _, fb, blk := scanNodeSubsts(r.Word, inPipe, depth); blk {
				return fb, true
			}
		}
		if r.Hdoc != nil && !isHeredocDelimiterQuoted(r.Word) {
			if fb, blk := scanUnquotedHdocSubsts(r.Hdoc, inPipe, depth); blk {
				return fb, true
			}
		}
	}
	stmtInPipe := inPipe || stmtHasFd0StdinInput(stmt.Redirs)
	if stmt.Cmd == nil {
		return "", false
	}
	switch cmd := stmt.Cmd.(type) {
	case *syntax.CallExpr:
		return inspectCallExpr(cmd, stmtInPipe, depth)
	case *syntax.BinaryCmd:
		if cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll {
			if fb, blk := inspectShellStmt(cmd.X, stmtInPipe, depth); blk {
				return fb, true
			}
			//Why: Any downstream pipeline stage sets inPipe=true so piping into a
			// shell interpreter is rejected without simulating data-flow.
			return inspectShellStmt(cmd.Y, true, depth)
		}
		if fb, blk := inspectShellStmt(cmd.X, stmtInPipe, depth); blk {
			return fb, true
		}
		return inspectShellStmt(cmd.Y, stmtInPipe, depth)
	case *syntax.TimeClause:
		return inspectShellStmt(cmd.Stmt, stmtInPipe, depth)
	case *syntax.Block:
		return inspectShellStmts(cmd.Stmts, stmtInPipe, depth)
	case *syntax.Subshell:
		return inspectShellStmts(cmd.Stmts, stmtInPipe, depth)
	case *syntax.IfClause:
		for cur := cmd; cur != nil; cur = cur.Else {
			if fb, blk := inspectShellStmts(cur.Cond, stmtInPipe, depth); blk {
				return fb, true
			}
			if fb, blk := inspectShellStmts(cur.Then, stmtInPipe, depth); blk {
				return fb, true
			}
		}
		return "", false
	case *syntax.WhileClause:
		if fb, blk := inspectShellStmts(cmd.Cond, stmtInPipe, depth); blk {
			return fb, true
		}
		return inspectShellStmts(cmd.Do, stmtInPipe, depth)
	case *syntax.ForClause:
		if cmd.Loop != nil {
			if _, fb, blk := scanNodeSubsts(cmd.Loop, stmtInPipe, depth); blk {
				return fb, true
			}
		}
		return inspectShellStmts(cmd.Do, stmtInPipe, depth)
	case *syntax.CaseClause:
		if cmd.Word != nil {
			if _, fb, blk := scanNodeSubsts(cmd.Word, stmtInPipe, depth); blk {
				return fb, true
			}
		}
		for _, item := range cmd.Items {
			if item == nil {
				continue
			}
			for _, pat := range item.Patterns {
				if _, fb, blk := scanNodeSubsts(pat, stmtInPipe, depth); blk {
					return fb, true
				}
			}
			if fb, blk := inspectShellStmts(item.Stmts, stmtInPipe, depth); blk {
				return fb, true
			}
		}
		return "", false
	case *syntax.FuncDecl:
		if cmd.Body != nil {
			return inspectShellStmt(cmd.Body, stmtInPipe, depth)
		}
		return "", false
	default:
		return inspectCompoundCommand(cmd, stmtInPipe, depth)
	}
}

func inspectCompoundCommand(cmd syntax.Command, inPipe bool, depth int) (string, bool) {
	var found string
	var blocked bool
	syntax.Walk(cmd, func(n syntax.Node) bool {
		if blocked || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Stmt:
			if fb, b := inspectShellStmt(node, inPipe, depth); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.CmdSubst:
			if fb, b := inspectShellStmts(node.Stmts, inPipe, depth+1); b {
				found, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			if fb, b := inspectShellStmts(node.Stmts, inPipe, depth+1); b {
				found, blocked = fb, true
			}
			return false
		}
		return true
	})
	return found, blocked
}

func inspectCallExpr(call *syntax.CallExpr, inPipe bool, depth int) (string, bool) {
	for _, a := range call.Assigns {
		if _, fb, blocked := scanNodeSubsts(a, inPipe, depth); blocked {
			return fb, true
		}
	}

	st := &callGuardState{expectCmd: true, inPipe: inPipe}
	for _, w := range call.Args {
		tok, hasSubst, fb, blocked := evalWordAndScanSubsts(w, inPipe, depth)
		if blocked {
			return fb, true
		}
		hasBrace := hasBraceExpansion(w)
		hasDyn := hasBrace || hasDynamicWordPart(w)
		if st.expectCmd {
			if hasBrace {
				return "brace-expansion", true
			}
			if tok == "" && !hasSubst && !hasDyn && !st.skipNextWrapperArg && st.skipPositionalArgs == 0 {
				continue
			}
			if fb, blk := st.handleCommandWord(tok, hasSubst); blk {
				return fb, true
			}
			continue
		}
		if hasBrace && (st.shellInterp || st.inSource) {
			return "brace-expansion", true
		}
		if tok == "" && !hasSubst && !hasDyn && !st.skipNextShellOptArg && !st.inSource {
			continue
		}
		if fb, blk := st.handleArgWord(tok, hasSubst, hasDyn); blk {
			return fb, true
		}
	}
	if st.shellInterp {
		//Why: Bare shell interpreter with no script file operand reads from stdin.
		return "shell-stdin", true
	}
	return "", false
}

type callGuardState struct {
	expectCmd           bool
	wrapperCmd          string
	skipNextWrapperArg  bool
	skipPositionalArgs  int
	shellInterp         bool
	shellForceStdin     bool
	shellFlagsDone      bool
	skipNextShellOptArg bool
	inSource            bool
	sourceConsumedArg   bool
	inPipe              bool
}

func (s *callGuardState) handleCommandWord(tok string, hasSubst bool) (string, bool) {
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
		//Why: Ban eval outright instead of recursively re-parsing dynamic strings.
		return "nested-shell", true
	case baseCmd == "source" || baseCmd == ".":
		s.inSource = true
	case isShellInterpreter(baseCmd):
		if s.inPipe {
			return "pipe-to-shell", true
		}
		s.shellInterp = true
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
		expectOtherNext, isSplit, unknownFlag := parseEnvWrapperFlag(tok)
		if isSplit {
			//Why: Ban env -S / --split-string outright instead of recursively re-parsing.
			return "nested-shell", true
		}
		if unknownFlag {
			return "wrapper-unknown-flag", true
		}
		if expectOtherNext {
			s.skipNextWrapperArg = true
		}
		return "", false
	}
	takesArg, unknownCluster := parseWrapperFlag(s.wrapperCmd, tok)
	if unknownCluster {
		return "wrapper-unknown-flag", true
	}
	if takesArg {
		s.skipNextWrapperArg = true
	}
	return "", false
}

func (s *callGuardState) handleArgWord(tok string, hasSubst, hasDynamic bool) (string, bool) {
	if s.inSource {
		if s.sourceConsumedArg || tok == "--" {
			return "", false
		}
		s.sourceConsumedArg = true
		if hasSubst || hasDynamic {
			return "source-dynamic", true
		}
		if isFdAliasPath(path.Clean(tok)) {
			return "source-stdin", true
		}
		return "", false
	}
	if !s.shellInterp {
		return "", false
	}
	if s.skipNextShellOptArg {
		s.skipNextShellOptArg = false
		return "", false
	}
	if !s.shellFlagsDone && tok == "--" {
		s.shellFlagsDone = true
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
			if hasCmdFlag {
				//Why: Ban sh/bash/zsh -c outright instead of recursively re-parsing scripts.
				return "nested-shell", true
			}
			if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && strings.ContainsRune(tok[1:], 's') {
				s.shellForceStdin = true
			}
			if takesOptArg {
				s.skipNextShellOptArg = true
			}
			return "", false
		}
	}
	if s.shellForceStdin {
		return "shell-stdin", true
	}
	if hasSubst {
		return "command-substitution", true
	}
	if hasDynamic {
		return "dynamic-eval", true
	}
	if isFdAliasPath(path.Clean(tok)) {
		return "shell-stdin", true
	}
	// Literal script file operand (e.g. `bash scripts/build.sh`): allow without recursion.
	s.shellInterp = false
	return "", false
}
