package task

import (
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// executorScanState tracks argument-level command execution patterns inside a
// single simple command (find -exec/-execdir/-ok/-okdir and inline interpreter
// payloads for python, perl, ruby, node, and awk) so substitution-style
// executors cannot bypass detectForbiddenShellCLI.
type executorScanState struct {
	inFind            bool
	inFindExec        bool
	findExecArgs      []string
	stdin             shellStdinCtx
	interpKind        string
	expectInterpCode  bool
	skipNextInterpArg bool
	awkHasFile        bool
	awkScannedProg    bool
	awkAfterDash      bool
}

func (s *executorScanState) enterCommand(baseCmd string) {
	lower := strings.ToLower(baseCmd)
	if lower == "find" {
		s.inFind = true
		return
	}
	s.interpKind = classifyScriptInterpreter(lower)
}

func classifyScriptInterpreter(baseCmd string) string {
	switch {
	case baseCmd == "python" || baseCmd == "python3" || strings.HasPrefix(baseCmd, "python3.") || strings.HasPrefix(baseCmd, "python2"):
		return "python"
	case baseCmd == "perl" || strings.HasPrefix(baseCmd, "perl5"):
		return "perl"
	case baseCmd == "ruby" || strings.HasPrefix(baseCmd, "ruby3") || strings.HasPrefix(baseCmd, "ruby2"):
		return "ruby"
	case baseCmd == "node" || baseCmd == "nodejs":
		return "node"
	case baseCmd == "awk" || baseCmd == "gawk" || baseCmd == "mawk" || baseCmd == "nawk":
		return "awk"
	default:
		return ""
	}
}

func (s *executorScanState) consumeArg(tok string, hasSubst, hasDynamic bool, depth int) (string, bool) {
	if s.inFind {
		if !s.inFindExec {
			switch tok {
			case "-exec", "-execdir", "-ok", "-okdir":
				s.inFindExec = true
				s.findExecArgs = nil
			}
			return "", false
		}
		if tok == ";" || tok == "+" {
			fb, blocked := s.flushFindExec(depth)
			s.inFindExec = false
			s.findExecArgs = nil
			return fb, blocked
		}
		//Why: Reject command substitutions and dynamic expansions on EVERY token
		// inside `find -exec` (not just argv[0]) because syntax.Quote turns `$CMD`
		// into a literal before re-parsing, which would hide `find . -exec sh -c "$CMD" \;`.
		// Literal `{}` is unaffected because isActiveBraceExp ignores empty braces.
		if hasSubst {
			return "command-substitution", true
		}
		if hasDynamic {
			return "dynamic-eval", true
		}
		s.findExecArgs = append(s.findExecArgs, tok)
		return "", false
	}

	if s.interpKind == "" {
		return "", false
	}
	if s.skipNextInterpArg {
		s.skipNextInterpArg = false
		return "", false
	}
	if s.expectInterpCode {
		s.expectInterpCode = false
		if hasDynamic {
			//Why: Fail closed on dynamic inline interpreter payloads (`python3 -c "$X"`,
			// `node -e "$JS"`, `perl -e "$P"`) because static scanning cannot see runtime code.
			return "dynamic-eval", true
		}
		return detectForbiddenInterpreterPayload(s.interpKind, tok, s.stdin, depth+1)
	}

	switch s.interpKind {
	case "python":
		if tok == "--" {
			s.interpKind = ""
			return "", false
		}
		if tok == "-c" {
			s.expectInterpCode = true
			return "", false
		}
		if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
			if hasDynamic {
				return "dynamic-eval", true
			}
			return detectForbiddenInterpreterPayload("python", tok[2:], s.stdin, depth+1)
		}
		if tok == "-m" || tok == "-W" || tok == "-X" {
			s.skipNextInterpArg = true
			return "", false
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") {
			if idx := strings.IndexByte(tok[1:], 'c'); idx >= 0 {
				rest := tok[2+idx:]
				if rest != "" {
					if hasDynamic {
						return "dynamic-eval", true
					}
					return detectForbiddenInterpreterPayload("python", rest, s.stdin, depth+1)
				}
				s.expectInterpCode = true
			}
			return "", false
		}
		if !strings.HasPrefix(tok, "-") {
			s.interpKind = ""
		}
	case "perl", "ruby":
		if tok == "--" {
			s.interpKind = ""
			return "", false
		}
		if tok == "-e" || (s.interpKind == "perl" && tok == "-E") {
			s.expectInterpCode = true
			return "", false
		}
		if (strings.HasPrefix(tok, "-e") || (s.interpKind == "perl" && strings.HasPrefix(tok, "-E"))) && len(tok) > 2 {
			if hasDynamic {
				return "dynamic-eval", true
			}
			return detectForbiddenInterpreterPayload(s.interpKind, tok[2:], s.stdin, depth+1)
		}
		if tok == "-I" || tok == "-M" || tok == "-m" || tok == "-r" || tok == "-C" {
			s.skipNextInterpArg = true
			return "", false
		}
		if !strings.HasPrefix(tok, "-") {
			s.interpKind = ""
		}
	case "node":
		if tok == "--" {
			s.interpKind = ""
			return "", false
		}
		switch tok {
		case "-e", "--eval", "-p", "--print":
			s.expectInterpCode = true
			return "", false
		case "-r", "--require", "-C", "--conditions":
			s.skipNextInterpArg = true
			return "", false
		}
		for _, prefix := range []string{"--eval=", "--print="} {
			if strings.HasPrefix(tok, prefix) {
				if hasDynamic {
					return "dynamic-eval", true
				}
				return detectForbiddenInterpreterPayload("node", strings.TrimPrefix(tok, prefix), s.stdin, depth+1)
			}
		}
		if !strings.HasPrefix(tok, "-") {
			s.interpKind = ""
		}
	case "awk":
		if !s.awkAfterDash {
			if tok == "--" {
				s.awkAfterDash = true
				return "", false
			}
			if tok == "-f" || tok == "--file" {
				s.awkHasFile = true
				s.skipNextInterpArg = true
				return "", false
			}
			if strings.HasPrefix(tok, "-f") || strings.HasPrefix(tok, "--file=") {
				s.awkHasFile = true
				return "", false
			}
			if tok == "-F" || tok == "-v" || tok == "--field-separator" || tok == "--assign" {
				s.skipNextInterpArg = true
				return "", false
			}
			if strings.HasPrefix(tok, "-") {
				return "", false
			}
		}
		if !s.awkHasFile && !s.awkScannedProg {
			s.awkScannedProg = true
			if hasDynamic {
				return "dynamic-eval", true
			}
			return detectForbiddenInterpreterPayload("awk", tok, s.stdin, depth+1)
		}
	}
	return "", false
}

func (s *executorScanState) flush(depth int) (string, bool) {
	if s.inFindExec && len(s.findExecArgs) > 0 {
		fb, blocked := s.flushFindExec(depth)
		s.inFindExec = false
		s.findExecArgs = nil
		return fb, blocked
	}
	return "", false
}

func (s *executorScanState) flushFindExec(depth int) (string, bool) {
	if len(s.findExecArgs) == 0 {
		return "", false
	}
	//Why: Quote each find -exec/-execdir/-ok/-okdir token with syntax.Quote before recursing
	// into detectForbiddenShellCLIDepth so nested `sh -c '...'` payloads retain their
	// argument boundaries and unquotable inputs fail closed.
	quoted := make([]string, 0, len(s.findExecArgs))
	for _, arg := range s.findExecArgs {
		q, err := syntax.Quote(arg, syntax.LangBash)
		if err != nil {
			return "parse-error", true
		}
		quoted = append(quoted, q)
	}
	return detectForbiddenShellCLIDepthCtx(strings.Join(quoted, " "), s.stdin, depth+1)
}

func detectForbiddenInterpreterPayload(kind, code string, stdin shellStdinCtx, depth int) (string, bool) {
	if !interpreterCodeHasExecPrimitive(kind, code) {
		return "", false
	}
	//Why: Inspect quoted string literals inside inline interpreter payloads whenever
	// a process-execution primitive is present (e.g. subprocess.run(["gh", ...]),
	// os.system("gh ..."), awk system("gh ..."), node execSync("gh ...")) without
	// flagging harmless print/JSON scripts, preserving inherited stdin context so
	// `echo 'gh ...' | python3 -c 'import os; os.system("bash")'` is caught.
	for _, lit := range extractCodeStringLiterals(code) {
		trimmed := strings.TrimSpace(lit)
		if trimmed == "" {
			continue
		}
		if fb, blocked := matchForbiddenForgeCLI(trimmed); blocked {
			return fb, true
		}
		if fb, blocked := detectForbiddenShellCLIDepthCtx(trimmed, stdin, depth+1); blocked {
			return fb, true
		}
	}
	return "", false
}

func interpreterCodeHasExecPrimitive(kind, code string) bool {
	lower := strings.ToLower(code)
	switch kind {
	case "python":
		for _, kw := range []string{"subprocess", "os.system", "os.popen", "os.exec", "os.spawn", "pty.spawn", "commands."} {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	case "perl":
		for _, kw := range []string{"system", "exec", "open", "qx", "`"} {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	case "ruby":
		for _, kw := range []string{"system", "exec", "spawn", "open3", "popen", "%x", "`"} {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	case "node":
		for _, kw := range []string{"child_process", "execsync", "execfile", "exec(", "spawn(", "spawnsync"} {
			if strings.Contains(lower, kw) {
				return true
			}
		}
	case "awk":
		return strings.Contains(lower, "system") || strings.Contains(code, "|")
	}
	return false
}

func extractCodeStringLiterals(code string) []string {
	var out []string
	n := len(code)
	for i := 0; i < n; i++ {
		ch := code[i]
		if ch != '\'' && ch != '"' && ch != '`' {
			continue
		}
		quote := ch
		i++
		var b strings.Builder
		for i < n && code[i] != quote {
			if code[i] == '\\' && i+1 < n && quote != '`' {
				b.WriteByte(code[i+1])
				i += 2
				continue
			}
			b.WriteByte(code[i])
			i++
		}
		if s := b.String(); s != "" {
			out = append(out, s)
		}
	}
	return out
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
	case "bash", "sh", "zsh", "dash", "ksh":
		return true
	default:
		return false
	}
}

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

func parseEnvWrapperFlag(tok string) (inlineSplit string, expectSplitNext, expectOtherNext, unknownFlag bool) {
	if tok == "-S" || tok == "--split-string" {
		return "", true, false, false
	}
	if strings.HasPrefix(tok, "--split-string=") {
		return strings.TrimPrefix(tok, "--split-string="), false, false, false
	}
	if strings.HasPrefix(tok, "--") {
		if strings.Contains(tok, "=") {
			return "", false, false, false
		}
		switch tok {
		case "--unset", "--chdir", "--argv0":
			return "", false, true, false
		//Why: GNU env `--block-signal`, `--default-signal`, and `--ignore-signal`
		// take OPTIONAL arguments via `=` only (already handled above); bare forms
		// do NOT consume the next token, so `env --block-signal gh ...` runs `gh`.
		case "--ignore-environment", "--null", "--debug", "--list-signal-handling",
			"--block-signal", "--default-signal", "--ignore-signal", "--help", "--version":
			return "", false, false, false
		default:
			//Why: Fail closed on unknown `--` options for `env` so an omitted
			// argument-taking long flag cannot misalign the wrapped command word.
			return "", false, false, true
		}
	}
	if len(tok) < 2 || tok[0] != '-' {
		return "", false, false, false
	}
	for i := 1; i < len(tok); i++ {
		switch tok[i] {
		case 'S':
			if i == len(tok)-1 {
				return "", true, false, false
			}
			return tok[i+1:], false, false, false
		case 'u', 'C', 'a':
			if i == len(tok)-1 {
				return "", false, true, false
			}
			return "", false, false, false
		case 'i', '0', 'v':
			continue
		default:
			return "", false, false, true
		}
	}
	return "", false, false, false
}

// parseWrapperFlag parses wrapper options getopt-style so clustered short options
// (e.g. `sudo -iu root`, `timeout -vk 5s 30s`, `xargs -rP 2`) consume their option
// argument accurately instead of mistaking the argument for the wrapped command.
func parseWrapperFlag(wrapper, opt string) (takesNextArg, unknownCluster bool) {
	if strings.HasPrefix(opt, "--") {
		if strings.Contains(opt, "=") {
			return false, false
		}
		if wrapperLongOptionTakesArg(wrapper, opt) {
			return true, false
		}
		if wrapperLongOptionIsBool(wrapper, opt) {
			return false, false
		}
		//Why: Fail closed on any unrecognized `--` option for ALL wrappers so
		// omitted long flags (e.g. `xargs --process-slot-var P`, `xvfb-run --server-num 99`)
		// cannot misalign the wrapped command word.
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
			//Why: In getopt short-option clusters, a value-taking flag consumes
			// the remainder of the token when attached (e.g. `-vk5s`), or the
			// next argv token when at the end of the cluster (e.g. `-vk 5s`).
			return j == len(opt)-1, false
		}
		if wrapper == "xargs" && (ch == 'e' || ch == 'i' || ch == 'l') {
			//Why: GNU xargs `-e`/`-i`/`-l` take optional ATTACHED arguments only;
			// they consume any trailing chars in the same token and never the next token.
			return false, false
		}
		if wrapperShortOptionIsBool(wrapper, ch) {
			continue
		}
		//Why: Fail closed on any unrecognized short option across all wrappers.
		return false, true
	}
	return false, false
}

func wrapperLongOptionTakesArg(wrapper, opt string) bool {
	switch wrapper {
	case "sudo":
		switch opt {
		case "--user", "--group", "--close-from", "--host", "--prompt",
			"--role", "--type", "--other-user", "--command-timeout",
			"--chdir", "--chroot":
			return true
		}
	case "timeout":
		return opt == "--kill-after" || opt == "--signal"
	case "nice":
		return opt == "--adjustment"
	case "time":
		return opt == "--format" || opt == "--output"
	case "xvfb-run":
		switch opt {
		case "--server-num", "--error-file", "--auth-file", "--server-args", "--wait":
			return true
		}
	case "xargs":
		switch opt {
		case "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-chars",
			"--process-slot-var":
			return true
		}
	}
	return false
}

func wrapperLongOptionIsBool(wrapper, opt string) bool {
	switch wrapper {
	case "sudo":
		switch opt {
		case "--askpass", "--background", "--bell", "--edit", "--help", "--list",
			"--login", "--non-interactive", "--preserve-env", "--remove-timestamp",
			"--reset-timestamp", "--set-home", "--shell", "--stdin", "--validate", "--version":
			return true
		}
	case "timeout":
		switch opt {
		case "--foreground", "--preserve-status", "--verbose", "--help", "--version":
			return true
		}
	case "nice", "nohup":
		return opt == "--help" || opt == "--version"
	case "time":
		switch opt {
		case "--append", "--portability", "--quiet", "--verbose", "--version", "--help":
			return true
		}
	case "xvfb-run":
		switch opt {
		case "--auto-servernum", "--listen-tcp", "--help":
			return true
		}
	case "xargs":
		switch opt {
		case "--null", "--exit", "--interactive", "--no-run-if-empty", "--open-tty",
			"--show-limits", "--verbose", "--help", "--version":
			return true
		}
	}
	return false
}

func wrapperShortOptionTakesArg(wrapper string, ch byte) bool {
	switch wrapper {
	case "sudo":
		switch ch {
		case 'u', 'g', 'C', 'h', 'p', 'r', 't', 'U', 'T', 'D', 'R':
			return true
		}
	case "exec":
		return ch == 'a'
	case "timeout":
		return ch == 'k' || ch == 's'
	case "nice":
		return ch == 'n'
	case "time":
		return ch == 'f' || ch == 'o'
	case "xvfb-run":
		switch ch {
		case 'n', 'e', 'f', 's', 'w':
			return true
		}
	case "xargs":
		switch ch {
		case 'a', 'd', 'E', 'I', 'L', 'n', 'P', 's':
			return true
		}
	}
	return false
}

func wrapperShortOptionIsBool(wrapper string, ch byte) bool {
	switch wrapper {
	case "sudo":
		switch ch {
		case 'A', 'B', 'E', 'H', 'K', 'N', 'P', 'S', 'V', 'b', 'e', 'i', 'k', 'l', 'n', 's', 'v':
			return true
		}
	case "command":
		return ch == 'p' || ch == 'v' || ch == 'V'
	case "exec":
		return ch == 'c' || ch == 'l'
	case "timeout":
		return ch == 'v'
	case "time":
		return ch == 'a' || ch == 'p' || ch == 'q' || ch == 'v' || ch == 'V'
	case "xvfb-run":
		return ch == 'a' || ch == 'l' || ch == 'h'
	case "xargs":
		switch ch {
		case '0', 'o', 'p', 'r', 't', 'x':
			return true
		}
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
