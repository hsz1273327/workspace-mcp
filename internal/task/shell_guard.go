package task

import (
	"path"
	"strings"
)

// detectForbiddenShellCLI inspects a shell script or command line and reports whether it
// invokes a forge CLI ("gh" or "tea", including absolute/relative paths to them) or uses
// command substitution ($(...) / `...`) directly as a command name in a shell command position.
// It is a workflow guardrail to keep gh/tea out of DevContainer shell runs; ordinary variable
// expansions like "$BIN" remain permitted to avoid breaking legitimate build scripts.
func detectForbiddenShellCLI(script string) (string, bool) {
	expectCmd := true
	wrapperCmd := ""
	skipNextWrapperArg := false
	i := 0
	n := len(script)

	for i < n {
		c := script[i]

		// Skip horizontal whitespace.
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}

		// Shell comment starting at a token boundary runs to end of line.
		if c == '#' {
			for i < n && script[i] != '\n' {
				i++
			}
			continue
		}

		// Skip shell redirection operators and their targets (e.g. `2>&1`, `1<&0`,
		// `>/dev/null`, `2> /tmp/err`, `&>/dev/null`) without consuming or resetting expectCmd.
		if nextIdx, isRedir, forbidden, blocked := skipShellRedirection(script, i); isRedir {
			if blocked {
				return forbidden, true
			}
			i = nextIdx
			continue
		}

		// Command separators and subshell/group openers reset command position.
		if c == ';' || c == '\n' || c == '|' || c == '&' || c == '(' || c == '{' {
			expectCmd = true
			wrapperCmd = ""
			skipNextWrapperArg = false
			i++
			continue
		}

		// Closing delimiters end the current command without starting a new one.
		if c == ')' || c == '}' {
			expectCmd = false
			wrapperCmd = ""
			skipNextWrapperArg = false
			i++
			continue
		}

		tok, nextIdx, hasSubst, forbidden, blocked := readShellWord(script, i)
		if blocked {
			return forbidden, true
		}
		i = nextIdx
		if tok == "" && !hasSubst {
			continue
		}

		if expectCmd {
			if skipNextWrapperArg {
				skipNextWrapperArg = false
				continue
			}
			if isShellEnvAssignment(tok) {
				continue
			}
			if hasSubst {
				return "command-substitution", true
			}
			if isShellCommandPrefix(tok) {
				wrapperCmd = tok
				continue
			}
			if wrapperCmd != "" && strings.HasPrefix(tok, "-") {
				if tok == "--" {
					wrapperCmd = ""
				} else if wrapperOptionTakesArg(wrapperCmd, tok) {
					skipNextWrapperArg = true
				}
				continue
			}
			wrapperCmd = ""
			if forbiddenCLI, ok := matchForbiddenForgeCLI(tok); ok {
				return forbiddenCLI, true
			}
			expectCmd = false
		}
	}

	return "", false
}

// skipShellRedirection checks if script[start:] begins with a shell redirection operator
// (optional fd digits + `<`/`>`, or `&>`/`&>>`), skips the operator and its target word
// (scanning any command substitutions inside the target), and returns the next index.
func skipShellRedirection(script string, start int) (nextIdx int, isRedir bool, forbidden string, blocked bool) {
	n := len(script)
	i := start

	// Optional file descriptor digits before < or >.
	for i < n && script[i] >= '0' && script[i] <= '9' {
		i++
	}

	if i == start && i+1 < n && script[i] == '&' && script[i+1] == '>' {
		// Bash &> or &>> redirection.
		i += 2
		if i < n && script[i] == '>' {
			i++
		}
	} else if i < n && (script[i] == '>' || script[i] == '<') {
		op := script[i]
		i++
		if i < n {
			switch {
			case op == '>' && (script[i] == '>' || script[i] == '&' || script[i] == '|'):
				i++
			case op == '<' && (script[i] == '&' || script[i] == '>'):
				i++
			case op == '<' && script[i] == '<':
				i++
				if i < n && (script[i] == '<' || script[i] == '-') {
					i++
				}
			}
		}
	} else {
		return start, false, "", false
	}

	// Skip horizontal whitespace between redirection operator and its target word.
	for i < n && (script[i] == ' ' || script[i] == '\t' || script[i] == '\r') {
		i++
	}
	if i < n && !isShellDelimiter(script[i]) {
		_, wordEnd, _, fb, blk := readShellWord(script, i)
		if blk {
			return wordEnd, true, fb, true
		}
		i = wordEnd
	}
	return i, true, "", false
}

func isShellDelimiter(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
		ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')' || ch == '{' || ch == '}' ||
		ch == '<' || ch == '>'
}

// readShellWord parses one shell word starting at start, recursively scanning any embedded
// command substitutions ($(...) and `...`) and normalizing Bash ANSI-C ($'...') / locale ($"...") quotes.
func readShellWord(script string, start int) (tok string, nextIdx int, hasSubst bool, forbidden string, blocked bool) {
	var word strings.Builder
	i := start
	n := len(script)

	for i < n {
		ch := script[i]
		if isShellDelimiter(ch) {
			break
		}

		switch ch {
		case '\\':
			i++
			if i < n {
				word.WriteByte(script[i])
				i++
			}
		case '\'':
			i++
			for i < n && script[i] != '\'' {
				word.WriteByte(script[i])
				i++
			}
			if i < n {
				i++ // consume closing single quote
			}
		case '"':
			i++
			for i < n && script[i] != '"' {
				if script[i] == '\\' && i+1 < n {
					word.WriteByte(script[i+1])
					i += 2
					continue
				}
				if script[i] == '$' && i+1 < n && script[i+1] == '(' {
					hasSubst = true
					inner, afterSubst := extractCommandSubst(script, i+2)
					if fb, ok := detectForbiddenShellCLI(inner); ok {
						return "", afterSubst, true, fb, true
					}
					i = afterSubst
					continue
				}
				if script[i] == '`' {
					hasSubst = true
					inner, afterSubst := extractBacktickSubst(script, i+1)
					if fb, ok := detectForbiddenShellCLI(inner); ok {
						return "", afterSubst, true, fb, true
					}
					i = afterSubst
					continue
				}
				word.WriteByte(script[i])
				i++
			}
			if i < n {
				i++ // consume closing double quote
			}
		case '$':
			if i+1 < n && script[i+1] == '(' {
				hasSubst = true
				inner, afterSubst := extractCommandSubst(script, i+2)
				if fb, ok := detectForbiddenShellCLI(inner); ok {
					return "", afterSubst, true, fb, true
				}
				i = afterSubst
				continue
			}
			if i+1 < n && script[i+1] == '\'' {
				// Bash ANSI-C quoting: $'...'
				i += 2
				for i < n && script[i] != '\'' {
					if script[i] == '\\' && i+1 < n {
						word.WriteByte(script[i+1])
						i += 2
						continue
					}
					word.WriteByte(script[i])
					i++
				}
				if i < n {
					i++ // consume closing single quote
				}
				continue
			}
			if i+1 < n && script[i+1] == '"' {
				// Bash locale translation quoting: $"..." -> drop leading '$' and parse double-quoted string.
				i++
				continue
			}
			word.WriteByte(ch)
			i++
		case '`':
			hasSubst = true
			inner, afterSubst := extractBacktickSubst(script, i+1)
			if fb, ok := detectForbiddenShellCLI(inner); ok {
				return "", afterSubst, true, fb, true
			}
			i = afterSubst
		default:
			word.WriteByte(ch)
			i++
		}
	}

	return word.String(), i, hasSubst, "", false
}

// extractCommandSubst extracts the body of $(...) starting at start (just after "$(")
// and returns the inner text plus the index immediately after the matching ')'.
func extractCommandSubst(s string, start int) (string, int) {
	depth := 1
	i := start
	n := len(s)
	inSingle := false
	inDouble := false

	for i < n && depth > 0 {
		ch := s[i]
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			i++
			continue
		}
		switch ch {
		case '\\':
			if i+1 < n {
				i += 2
				continue
			}
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return s[start:i], i + 1
			}
		}
		i++
	}
	return s[start:i], i
}

// extractBacktickSubst extracts the body of `...` starting at start (just after opening '`')
// and returns the inner text plus the index immediately after the closing '`'.
func extractBacktickSubst(s string, start int) (string, int) {
	i := start
	n := len(s)
	for i < n {
		if s[i] == '\\' && i+1 < n {
			i += 2
			continue
		}
		if s[i] == '`' {
			return s[start:i], i + 1
		}
		i++
	}
	return s[start:i], i
}

func isShellEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		c := tok[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isShellCommandPrefix(tok string) bool {
	switch tok {
	case "if", "then", "else", "elif", "do", "while", "until", "!", "time", "env", "command", "exec", "nohup", "builtin", "sudo":
		return true
	default:
		return false
	}
}

func wrapperOptionTakesArg(wrapper, opt string) bool {
	if strings.Contains(opt, "=") {
		return false
	}
	switch wrapper {
	case "sudo":
		switch opt {
		case "-u", "--user", "-g", "--group", "-C", "--close-from", "-h", "--host",
			"-p", "--prompt", "-r", "--role", "-t", "--type", "-U", "--other-user",
			"-T", "--command-timeout", "-D", "--chdir", "-R", "--chroot":
			return true
		}
	case "env":
		switch opt {
		case "-u", "--unset", "-C", "--chdir", "-S", "--split-string":
			return true
		}
	case "exec":
		return opt == "-a"
	}
	return false
}

func matchForbiddenForgeCLI(tok string) (string, bool) {
	base := path.Base(tok)
	if base == "gh" || base == "tea" {
		return base, true
	}
	return "", false
}
