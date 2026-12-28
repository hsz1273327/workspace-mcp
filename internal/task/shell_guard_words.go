package task

import (
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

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
