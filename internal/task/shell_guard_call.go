package task

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func inspectCallExpr(call *syntax.CallExpr, stdin shellStdinCtx, parentCtx *shellStdinCtx, depth int) (string, bool) {
	for _, a := range call.Assigns {
		//Why: Walk the entire assignment AST (including a.Index, a.Value, and array element
		// indices/values) so nested command substitutions like arr[$(gh auth token)]=1 are
		// always inspected.
		if _, fb, blocked := scanNodeSubstsCtx(a, stdin, depth); blocked {
			return fb, true
		}
	}

	st := &callGuardState{
		parentCtx:          parentCtx,
		depth:              depth,
		expectCmd:          true,
		inPipe:             stdin.inPipe,
		dynamicHdoc:        stdin.dynamicHdoc,
		pendingHdocs:       stdin.hdocs,
		pendingHereStrings: stdin.hereStrings,
		execScan:           executorScanState{stdin: stdin},
	}
	for _, w := range call.Args {
		tok, hasSubst, fb, blocked := evalWordAndScanSubstsCtx(w, stdin, depth)
		if blocked {
			return fb, true
		}
		hasBrace := hasBraceExpansion(w)
		hasDyn := hasBrace || hasDynamicWordPart(w)
		if st.expectCmd {
			if hasBrace {
				//Why: Fail closed on unquoted brace expansion in command/wrapper position
				// (e.g. `{bash,-c} 'gh auth token'` or `{g,t}{h,ea} auth token`) because
				// Bash expands braces into multiple argv tokens before command lookup.
				return "brace-expansion", true
			}
			//Why: Do not skip empty decoded words while wrapper option state expects an
			// argument (e.g. `sudo -p '' gh auth token` or `env -u '' gh auth status`);
			// otherwise the following command token is swallowed as the option value.
			if tok == "" && !hasSubst && !hasDyn && !st.skipNextWrapperArg && !st.expectXargsRepl && !st.nextIsEnvSplitStr && st.skipPositionalArgs == 0 {
				continue
			}
			if fb, blk := st.handleCommandWord(tok, hasSubst, hasDyn); blk {
				return fb, true
			}
			continue
		}
		if hasBrace && (st.shellInterp || st.inEval || st.inSource || st.inEnvSplit || st.execScan.inFindExec || st.execScan.interpKind != "") {
			return "brace-expansion", true
		}
		//Why: Preserve empty string arguments whenever an option parser expects a value
		// (including interpreter `-F ''` / `-I ''`, `expectInterpCode`, and `source ''`)
		// so the following code/flag token is never swallowed as the option value.
		if tok == "" && !hasSubst && !hasDyn && !st.skipNextShellOptArg && !st.shellCmdFlag && !st.inEval && !st.inSource && !st.inEnvSplit && !st.execScan.inFindExec && !st.execScan.skipNextInterpArg && !st.execScan.expectInterpCode {
			continue
		}
		if fb, blk := st.handleArgWord(tok, hasSubst, hasDyn); blk {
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
	expectXargsRepl     bool
	xargsRepl           string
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
	dynamicHdoc         bool
	parentCtx           *shellStdinCtx
	execScan            executorScanState
}

func (s *callGuardState) stdinCtx() shellStdinCtx {
	return shellStdinCtx{inPipe: s.inPipe, dynamicHdoc: s.dynamicHdoc, hdocs: s.pendingHdocs, hereStrings: s.pendingHereStrings}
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
			//Why: `eval` executes in the current shell, so persistent `exec` fd0
			// redirections inside the eval payload must propagate back to parentCtx.
			before := s.stdinCtx()
			evalCtx := before
			if fb, blocked := detectForbiddenShellCLIDepthCtxMut(joined, &evalCtx, s.depth+1); blocked {
				return fb, true
			}
			if s.parentCtx != nil {
				if evalCtx.inPipe && !before.inPipe {
					s.parentCtx.inPipe = true
				}
				if evalCtx.dynamicHdoc && !before.dynamicHdoc {
					s.parentCtx.dynamicHdoc = true
				}
				if len(evalCtx.hdocs) > len(before.hdocs) {
					s.parentCtx.hdocs = append(append([]*syntax.Word(nil), s.parentCtx.hdocs...), evalCtx.hdocs[len(before.hdocs):]...)
				}
				if len(evalCtx.hereStrings) > len(before.hereStrings) {
					s.parentCtx.hereStrings = append(append([]string(nil), s.parentCtx.hereStrings...), evalCtx.hereStrings[len(before.hereStrings):]...)
				}
			}
		}
	}
	if s.shellReadsStdin {
		//Why: Defer scanning heredoc/here-string stdin scripts until arguments are parsed
		// so `bash -c 'cat' <<< 'gh auth token'` and `bash scripts/build.sh <<'EOF'`
		// (which do not execute stdin as a shell script) are not falsely rejected.
		if s.dynamicHdoc {
			//Why: Fail closed when a shell interpreter reads an unquoted heredoc or
			// here-string containing dynamic expansions (`bash <<< "$X"`,
			// `bash <<EOF ... $X ... EOF`) whose runtime value cannot be statically verified.
			return "dynamic-eval", true
		}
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

func (s *callGuardState) handleCommandWord(tok string, hasSubst, hasDynamic bool) (string, bool) {
	if s.nextIsEnvSplitStr {
		s.nextIsEnvSplitStr = false
		if hasSubst {
			return "command-substitution", true
		}
		if hasDynamic {
			//Why: Fail closed on dynamic `env -S "$X"` split strings so runtime
			// variable expansion cannot smuggle `bash -c` or forge CLIs past the AST.
			return "dynamic-eval", true
		}
		s.inEnvSplit = true
		s.envSplitStr = tok
		s.expectCmd = false
		return "", false
	}
	if s.expectXargsRepl {
		s.expectXargsRepl = false
		s.xargsRepl = tok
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
		return s.handleWrapperFlag(tok, hasDynamic)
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
	if s.xargsRepl != "" && strings.Contains(tok, s.xargsRepl) {
		//Why: Fail closed when `xargs -I<repl>` substitutes stdin items into the
		// wrapped command word itself (e.g. `xargs -I{} {} auth token < items`).
		return "dynamic-eval", true
	}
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

func (s *callGuardState) handleWrapperFlag(tok string, hasDynamic bool) (string, bool) {
	if tok == "--" {
		s.wrapperCmd = ""
		return "", false
	}
	if s.wrapperCmd == "env" {
		inlineSplit, expectSplitNext, expectOtherNext, unknownFlag := parseEnvWrapperFlag(tok)
		if unknownFlag {
			return "wrapper-unknown-flag", true
		}
		if inlineSplit != "" {
			if hasDynamic {
				return "dynamic-eval", true
			}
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
	takesArg, unknownCluster := parseWrapperFlag(s.wrapperCmd, tok)
	if unknownCluster {
		//Why: Fail closed on unknown short-option clusters for wrappers with
		// argument-taking flags so an unrecognized cluster cannot misalign the
		// wrapped command position (e.g. `sudo -z foo gh auth token`).
		return "wrapper-unknown-flag", true
	}
	if s.wrapperCmd == "xargs" && strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
		if idx := strings.IndexByte(tok[1:], 'I'); idx >= 0 {
			//Why: Capture the `xargs -I<repl>` / `-I <repl>` replacement string so
			// runtime substitution into the command word or `-c`/interpreter payload
			// is treated as dynamic expansion.
			if rest := tok[2+idx:]; rest != "" {
				s.xargsRepl = rest
			} else {
				s.expectXargsRepl = true
			}
			return "", false
		}
	}
	if takesArg {
		s.skipNextWrapperArg = true
	}
	return "", false
}

func (s *callGuardState) handleSourceArg(tok string, hasDynamic bool) (string, bool) {
	if s.sourceConsumedArg {
		return "", false
	}
	if tok == "--" {
		return "", false
	}
	s.sourceConsumedArg = true
	if hasDynamic {
		//Why: Fail closed on any dynamic `source`/`.` operand (`$F`, `$$`, `<(cmd)`,
		// `$(cmd)`, `$((...))`) so runtime expansion cannot resolve to fd0 or a crafted script.
		return "source-dynamic", true
	}
	if isFdAliasPath(path.Clean(tok)) {
		//Why: Fail closed unconditionally on sourcing any fd alias path
		// (`/dev/stdin`, `/dev/fd/<n>`, `/proc/.../fd/<n>`).
		return "source-stdin", true
	}
	return "", false
}

func isFdAliasPath(cleaned string) bool {
	//Why: Match absolute, relative (`dev/stdin`, `./dev/fd/3`), traversal (`../dev/stdin`),
	// and multi-segment Linux procfs fd paths (`/proc/self/fd/3`, `/proc/self/task/<tid>/fd/0`)
	// for ANY numeric file descriptor so `bash /dev/fd/3 3<<'EOF'` cannot bypass scanning.
	rel := strings.TrimPrefix(cleaned, "/")
	if rel == "dev/stdin" || strings.HasSuffix(cleaned, "/dev/stdin") {
		return true
	}
	if idx := strings.LastIndex(rel, "dev/fd/"); idx >= 0 && (idx == 0 || rel[idx-1] == '/') {
		fdPart := rel[idx+len("dev/fd/"):]
		if isAllASCII(fdPart, isASCIIDigit) {
			return true
		}
	}
	if strings.HasPrefix(rel, "proc/") || strings.Contains(cleaned, "/proc/") {
		if idx := strings.LastIndex(rel, "/fd/"); idx >= 0 {
			fdPart := rel[idx+len("/fd/"):]
			if isAllASCII(fdPart, isASCIIDigit) {
				return true
			}
		}
	}
	return false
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

func (s *callGuardState) handleArgWord(tok string, hasSubst, hasDynamic bool) (string, bool) {
	if s.xargsRepl != "" && strings.Contains(tok, s.xargsRepl) {
		//Why: Treat `xargs -I<repl>` placeholders inside arguments as dynamic so
		// `xargs -I{} sh -c '{} auth token' < file` fails closed as dynamic-eval.
		hasDynamic = true
	}
	if s.inEnvSplit {
		if hasSubst {
			return "command-substitution", true
		}
		if hasDynamic {
			return "dynamic-eval", true
		}
		s.envSplitTail = append(s.envSplitTail, tok)
		return "", false
	}
	if s.inEval {
		if hasSubst {
			return "command-substitution", true
		}
		if hasDynamic {
			//Why: Fail closed on dynamic `eval "$X"` payloads so runtime variable
			// expansion cannot bypass static AST inspection.
			return "dynamic-eval", true
		}
		s.evalArgs = append(s.evalArgs, tok)
		return "", false
	}
	if s.inSource {
		return s.handleSourceArg(tok, hasSubst || hasDynamic)
	}
	if fb, blocked := s.execScan.consumeArg(tok, hasSubst, hasDynamic, s.depth); blocked {
		return fb, true
	}
	if s.shellInterp {
		return s.handleShellInterpArg(tok, hasSubst, hasDynamic)
	}
	return "", false
}

func (s *callGuardState) handleShellInterpArg(tok string, hasSubst, hasDynamic bool) (string, bool) {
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
		if hasDynamic {
			//Why: Fail closed on dynamic `-c` payloads (`bash -c "$X"`) where outer
			// expansion hides the executed command string from static AST parsing.
			return "dynamic-eval", true
		}
		return detectForbiddenShellCLIDepthCtx(tok, s.stdinCtx(), s.depth+1)
	}
	if hasSubst {
		//Why: Fail closed on dynamic script operands such as `bash <(echo 'gh auth token')`.
		return "command-substitution", true
	}
	if hasDynamic {
		//Why: Fail closed on dynamic script paths (`bash "$S"`) so runtime expansion
		// cannot resolve to `/dev/stdin` or a crafted script path.
		return "dynamic-eval", true
	}
	if isFdAliasPath(path.Clean(tok)) {
		//Why: `bash /dev/stdin <<< '...'` and `sh /dev/fd/0 <<'EOF'` execute stdin
		// via a script operand path; fail closed instead of clearing shellReadsStdin.
		return "shell-stdin", true
	}
	s.shellInterp = false
	if !s.shellForceStdin {
		s.shellReadsStdin = false
	}
	return "", false
}
