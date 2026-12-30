package task

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

func scanNodeSubsts(root syntax.Node, inPipe bool, depth int) (hasSubst bool, forbidden string, blocked bool) {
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
			if fb, b := inspectShellStmts(node.Stmts, inPipe, depth+1); b {
				forbidden, blocked = fb, true
			}
			return false
		case *syntax.ProcSubst:
			hasSubst = true
			if fb, b := inspectShellStmts(node.Stmts, inPipe, depth+1); b {
				forbidden, blocked = fb, true
			}
			return false
		}
		return true
	})
	return hasSubst, forbidden, blocked
}

// evalWordAndScanSubsts inspects command/process substitutions inside w on the single-parse
// AST and decodes the static word parts via mvdan.cc/sh/v3/expand.Literal.
func evalWordAndScanSubsts(w *syntax.Word, inPipe bool, depth int) (tok string, hasSubst bool, forbidden string, blocked bool) {
	if w == nil {
		return "", false, "", false
	}
	subst, fb, blk := scanNodeSubsts(w, inPipe, depth)
	if blk {
		return "", true, fb, true
	}
	staticTok, _ := decodeWordStatic(w)
	return staticTok, subst, "", false
}

// decodeWordStatic uses mvdan.cc/sh/v3/expand.Literal to unquote a shell word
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
		return printSyntaxNode(&syntax.Word{Parts: staticParts}), hasSubst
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
			// argument accounting never collapses `sudo -u $(id -un) gh` to empty.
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

// isHeredocDelimiterQuoted reports whether the heredoc delimiter AST word contains
// any quoting (single quotes, double quotes, or backslash escapes).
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

func isFdAliasPath(cleaned string) bool {
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "dev/stdin" || strings.HasSuffix(cleaned, "/dev/stdin") {
		return true
	}
	if idx := strings.LastIndex(rel, "dev/fd/"); idx >= 0 && (idx == 0 || rel[idx-1] == '/') {
		if isAllASCII(rel[idx+len("dev/fd/"):], isASCIIDigit) {
			return true
		}
	}
	if strings.HasPrefix(rel, "proc/") || strings.Contains(cleaned, "/proc/") {
		if idx := strings.LastIndex(rel, "/fd/"); idx >= 0 && isAllASCII(rel[idx+len("/fd/"):], isASCIIDigit) {
			return true
		}
	}
	return false
}

func matchShellCommandPrefix(tok string) (string, bool) {
	base := path.Base(tok)
	switch base {
	case "time", "env", "command", "exec", "nohup", "builtin", "sudo", "xargs", "timeout", "nice", "busybox", "toybox", "xvfb-run":
		return base, true
	default:
		return "", false
	}
}

func isShellInterpreter(base string) bool {
	switch base {
	case "bash", "sh", "zsh", "dash", "ksh", "ash", "mksh":
		return true
	default:
		return false
	}
}

//Why: hand-rolled short-flag cluster scanner for already-tokenized shell interpreter flags;
// full shell syntax parsing is delegated to mvdan.cc/sh/v3/syntax in shell_guard.go.
func parseShellInterpShortFlag(tok string) (hasCmdFlag, takesOptArg bool) {
	if len(tok) < 2 || (tok[0] != '-' && tok[0] != '+') || strings.HasPrefix(tok, "--") || strings.Contains(tok, "=") {
		return false, false
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case 'c':
			if tok[0] == '-' {
				hasCmdFlag = true
			}
		case 'o', 'O':
			if i == len(tok)-1 {
				takesOptArg = true
			}
			return hasCmdFlag, takesOptArg
		}
	}
	return hasCmdFlag, takesOptArg
}

func parseEnvWrapperFlag(tok string) (expectOtherNext, isSplit, unknownFlag bool) {
	if tok == "-S" || tok == "--split-string" || strings.HasPrefix(tok, "--split-string=") {
		return false, true, false
	}
	if strings.HasPrefix(tok, "--") {
		name, hasEq := splitFlagName(tok)
		switch name {
		case "--unset", "--chdir":
			return !hasEq, false, false
		case "--ignore-environment":
			return false, false, hasEq
		default:
			return false, false, true
		}
	}
	if len(tok) < 2 || tok[0] != '-' {
		return false, false, false
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case 'S':
			return false, true, false
		case 'u', 'C':
			return i == len(tok)-1, false, false
		case 'i':
			continue
		default:
			return false, false, true
		}
	}
	return false, false, false
}

func parseWrapperFlag(wrapper, opt string) (takesNextArg, unknownCluster bool) {
	if strings.HasPrefix(opt, "--") {
		name, hasEq := splitFlagName(opt)
		if wrapperLongOptionTakesArg(wrapper, name) {
			return !hasEq, false
		}
		if !hasEq && wrapperLongOptionIsBool(wrapper, name) {
			return false, false
		}
		return false, true
	}
	if !strings.HasPrefix(opt, "-") || len(opt) < 2 {
		return false, false
	}
	if wrapper == "nice" && isAllASCII(opt[1:], isASCIIDigit) {
		return false, false
	}
	for j := 1; j < len(opt); j++ {
		ch := opt[j]
		if wrapperShortOptionTakesArg(wrapper, ch) {
			return j == len(opt)-1, false
		}
		if wrapperShortOptionIsBool(wrapper, ch) {
			continue
		}
		return false, true
	}
	return false, false
}

func wrapperLongOptionTakesArg(wrapper, opt string) bool {
	switch wrapper {
	case "sudo":
		return opt == "--user"
	case "timeout":
		return opt == "--kill-after" || opt == "--signal"
	case "nice":
		return opt == "--adjustment"
	case "xvfb-run":
		return opt == "--server-num" || opt == "--server-args"
	case "xargs":
		return opt == "--max-args" || opt == "--max-procs"
	}
	return false
}

func wrapperLongOptionIsBool(wrapper, opt string) bool {
	switch wrapper {
	case "sudo":
		switch opt {
		case "--login", "--non-interactive", "--preserve-env", "--set-home":
			return true
		}
	case "timeout":
		return opt == "--foreground" || opt == "--preserve-status" || opt == "--verbose"
	case "time":
		return opt == "--portability"
	case "xvfb-run":
		return opt == "--auto-servernum"
	case "xargs":
		return opt == "--null" || opt == "--no-run-if-empty" || opt == "--verbose"
	}
	return false
}

func wrapperShortOptionTakesArg(wrapper string, ch byte) bool {
	switch wrapper {
	case "sudo":
		return ch == 'u'
	case "exec":
		return ch == 'a'
	case "timeout":
		return ch == 'k' || ch == 's'
	case "nice":
		return ch == 'n'
	case "xvfb-run":
		return ch == 'n' || ch == 's'
	case "xargs":
		return ch == 'n' || ch == 'P' || ch == 'I' || ch == 'L'
	}
	return false
}

func wrapperShortOptionIsBool(wrapper string, ch byte) bool {
	switch wrapper {
	case "sudo":
		return ch == 'E' || ch == 'H' || ch == 'i' || ch == 'n'
	case "command":
		return ch == 'p' || ch == 'v' || ch == 'V'
	case "exec":
		return ch == 'c' || ch == 'l'
	case "timeout":
		return ch == 'v'
	case "time":
		return ch == 'p'
	case "xvfb-run":
		return ch == 'a'
	case "xargs":
		return ch == '0' || ch == 'r' || ch == 't'
	}
	return false
}

func isShellEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	return eq > 0 && syntax.ValidName(tok[:eq])
}

func matchForbiddenForgeCLI(tok string) (string, bool) {
	base := path.Base(tok)
	if base == "gh" || base == "tea" {
		return base, true
	}
	return "", false
}

// scanUnquotedHdocSubsts inspects an unquoted heredoc body for command/process
// substitutions without recursive string re-parsing. In mvdan.cc/sh/v3 v3.13.1,
// a line continuation splitting `$` and `(` emits adjacent *syntax.Lit parts;
// fail closed directly on that boundary as command-substitution.
func scanUnquotedHdocSubsts(w *syntax.Word, inPipe bool, depth int) (string, bool) {
	if _, fb, blk := scanNodeSubsts(w, inPipe, depth); blk {
		return fb, true
	}
	for i := 0; i+1 < len(w.Parts); i++ {
		left, okL := w.Parts[i].(*syntax.Lit)
		right, okR := w.Parts[i+1].(*syntax.Lit)
		if !okL || !okR {
			continue
		}
		if strings.HasSuffix(left.Value, "$") && strings.HasPrefix(right.Value, "(") {
			return "command-substitution", true
		}
	}
	return "", false
}
