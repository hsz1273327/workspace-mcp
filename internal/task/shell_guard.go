package task

import (
	"fmt"
	"path"
	"strings"
)

type pendingHeredoc struct {
	delimiter     string
	stripTabs     bool
	quoted        bool
	asShellScript bool
}

// formatForbiddenShellCLIError returns a clear, tool-specific error message explaining
// why detectForbiddenShellCLI rejected a script or command.
func formatForbiddenShellCLIError(toolName, forbidden string) error {
	if forbidden == "command-substitution" {
		return fmt.Errorf("dynamic command name via command substitution ($(...) or backticks) is not allowed in %s; invoke the target command directly (or use forge_workflow for gh/tea)", toolName)
	}
	return fmt.Errorf("direct invocation of %q is not allowed in %s; use forge_workflow instead so control-plane credentials are used outside DevContainer", forbidden, toolName)
}

// detectForbiddenShellCLI inspects a shell script or command line and reports whether it
// invokes a forge CLI ("gh" or "tea", including absolute/relative paths to them) or uses
// command substitution ($(...) / `...`) directly as a command name in a shell command position.
// It is a workflow guardrail to keep gh/tea out of DevContainer shell runs; ordinary variable
// expansions like "$BIN" remain permitted to avoid breaking legitimate build scripts.
const maxShellGuardDepth = 8

func detectForbiddenShellCLI(script string) (string, bool) {
	return detectForbiddenShellCLIDepth(script, 0)
}

func detectForbiddenShellCLIDepth(script string, depth int) (string, bool) {
	if depth > maxShellGuardDepth {
		//Why: Fail closed past maxShellGuardDepth so deeply nested eval / bash -c /
		// command-substitution chains cannot hide forbidden forge CLI invocations.
		return "nesting-depth", true
	}
	s := shellGuardScanner{
		depth:     depth,
		expectCmd: true,
	}
	return s.scan(script)
}

type shellGuardScanner struct {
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
	pendingHereStrings  []string
	cmdArgs             []string
	pipedInputs         []string
	execScan            executorScanState
	pendingHeredocs     []pendingHeredoc
}

func (s *shellGuardScanner) flushEval() (string, bool) {
	if !s.inEval {
		return "", false
	}
	joined := strings.Join(s.evalArgs, " ")
	s.inEval = false
	s.evalArgs = nil
	if strings.TrimSpace(joined) == "" {
		return "", false
	}
	return detectForbiddenShellCLIDepth(joined, s.depth+1)
}

func (s *shellGuardScanner) flushPending() (string, bool) {
	if fb, blocked := s.flushEval(); blocked {
		return fb, true
	}
	return s.execScan.flush(s.depth)
}

func (s *shellGuardScanner) resetCmdState() {
	s.wrapperCmd = ""
	s.skipNextWrapperArg = false
	s.nextIsEnvSplitStr = false
	s.skipPositionalArgs = 0
	s.shellInterp = false
	s.skipNextShellOptArg = false
	s.nextIsShellScript = false
	s.pendingHereStrings = nil
	s.cmdArgs = nil
	s.execScan.reset()
}

func (s *shellGuardScanner) scan(script string) (string, bool) {
	i := 0
	n := len(script)

	for i < n {
		c := script[i]

		// Skip horizontal whitespace.
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}

		// Skip POSIX/Bash backslash-newline line continuations without resetting expectCmd.
		if adv := lineContinuationLen(script, i); adv > 0 {
			i += adv
			continue
		}

		// Shell comment starting at a token boundary runs to end of line.
		if c == '#' {
			for i < n && script[i] != '\n' {
				i++
			}
			continue
		}

		// Skip shell redirection operators and their targets without consuming or resetting expectCmd.
		if nextIdx, isRedir, fb, blocked := s.handleRedirection(script, i); isRedir {
			if blocked {
				return fb, true
			}
			i = nextIdx
			continue
		}

		// Newline resets command position and begins any pending heredoc bodies.
		if c == '\n' {
			if fb, blocked := s.flushPending(); blocked {
				return fb, true
			}
			s.expectCmd = true
			s.resetCmdState()
			i++
			s.pipedInputs = nil
			if len(s.pendingHeredocs) > 0 {
				nextIdx, fb, blocked := consumePendingHeredocs(script, i, s.pendingHeredocs, s.depth)
				s.pendingHeredocs = nil
				if blocked {
					return fb, true
				}
				i = nextIdx
			}
			continue
		}

		// Command separators and subshell/group openers reset command position.
		if c == ';' || c == '|' || c == '&' || c == '(' || c == '{' {
			if fb, blocked := s.flushPending(); blocked {
				return fb, true
			}
			isSinglePipe := c == '|' && (i+1 >= n || script[i+1] != '|')
			if isSinglePipe {
				s.pipedInputs = append([]string(nil), s.cmdArgs...)
			} else {
				s.pipedInputs = nil
			}
			s.expectCmd = true
			s.resetCmdState()
			if c == '|' && i+1 < n && script[i+1] == '|' {
				i += 2
			} else {
				i++
			}
			continue
		}

		// Closing delimiters end the current command without starting a new one.
		if c == ')' || c == '}' {
			if fb, blocked := s.flushPending(); blocked {
				return fb, true
			}
			s.pipedInputs = nil
			s.expectCmd = false
			s.resetCmdState()
			i++
			continue
		}

		tok, nextIdx, hasSubst, forbidden, blocked := readShellWord(script, i, s.depth)
		if blocked {
			return forbidden, true
		}
		i = nextIdx
		if tok == "" && !hasSubst {
			continue
		}

		if s.expectCmd {
			if fb, blk := s.handleCommandWord(tok, hasSubst); blk {
				return fb, true
			}
			continue
		}

		if fb, blk := s.handleArgWord(tok, hasSubst); blk {
			return fb, true
		}
	}

	return s.flushPending()
}

func (s *shellGuardScanner) handleRedirection(script string, i int) (int, bool, string, bool) {
	nextIdx, isRedir, hd, hereStr, isHereStr, forbidden, blocked := skipShellRedirection(script, i, s.depth)
	if !isRedir {
		return i, false, "", false
	}
	if blocked {
		return nextIdx, true, forbidden, true
	}
	if hd != nil {
		if s.shellInterp {
			hd.asShellScript = true
		}
		s.pendingHeredocs = append(s.pendingHeredocs, *hd)
	}
	if isHereStr && strings.TrimSpace(hereStr) != "" {
		if s.shellInterp {
			if fb, blk := detectForbiddenShellCLIDepth(hereStr, s.depth+1); blk {
				return nextIdx, true, fb, true
			}
		} else {
			s.pendingHereStrings = append(s.pendingHereStrings, hereStr)
		}
	}
	return nextIdx, true, "", false
}

func (s *shellGuardScanner) handleCommandWord(tok string, hasSubst bool) (string, bool) {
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

func (s *shellGuardScanner) handleWrapperFlag(tok string) (string, bool) {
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

func (s *shellGuardScanner) enterShellInterpreter() (string, bool) {
	s.shellInterp = true
	for idx := range s.pendingHeredocs {
		s.pendingHeredocs[idx].asShellScript = true
	}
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

func (s *shellGuardScanner) handleArgWord(tok string, hasSubst bool) (string, bool) {
	if s.inEval {
		s.evalArgs = append(s.evalArgs, tok)
		return "", false
	}
	if fb, blocked := s.execScan.consumeArg(tok, hasSubst, s.depth); blocked {
		return fb, true
	}
	if !strings.HasPrefix(tok, "-") {
		s.cmdArgs = append(s.cmdArgs, tok)
	}
	if s.shellInterp {
		return s.handleShellInterpArg(tok, hasSubst)
	}
	return "", false
}

func (s *shellGuardScanner) handleShellInterpArg(tok string, hasSubst bool) (string, bool) {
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
