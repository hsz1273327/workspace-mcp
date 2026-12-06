package task

import (
	"path"
	"strings"
)

// detectForbiddenShellCLI inspects a shell script or command line and reports whether it
// invokes a forge CLI ("gh" or "tea", including absolute/relative paths to them) in a shell
// command position. String arguments, comments, and unrelated identifiers are ignored, while
// command substitutions ($(...) and `...`) are scanned recursively.
func detectForbiddenShellCLI(script string) (string, bool) {
	expectCmd := true
	inWrapper := false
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

		// Redirections like >&2 or <&0 must not be treated as background `&` separators.
		if (c == '>' || c == '<') && i+1 < n && script[i+1] == '&' {
			i += 2
			continue
		}

		// Command separators and subshell/group openers reset command position.
		if c == ';' || c == '\n' || c == '|' || c == '&' || c == '(' || c == '{' {
			expectCmd = true
			inWrapper = false
			i++
			continue
		}

		// Closing delimiters end the current command without starting a new one.
		if c == ')' || c == '}' {
			expectCmd = false
			inWrapper = false
			i++
			continue
		}

		// Parse one shell word, recursively scanning any embedded command substitutions.
		var word strings.Builder
		for i < n {
			ch := script[i]
			if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
				ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')' || ch == '{' || ch == '}' {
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
						inner, nextIdx := extractCommandSubst(script, i+2)
						if forbidden, ok := detectForbiddenShellCLI(inner); ok {
							return forbidden, true
						}
						i = nextIdx
						continue
					}
					if script[i] == '`' {
						inner, nextIdx := extractBacktickSubst(script, i+1)
						if forbidden, ok := detectForbiddenShellCLI(inner); ok {
							return forbidden, true
						}
						i = nextIdx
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
					inner, nextIdx := extractCommandSubst(script, i+2)
					if forbidden, ok := detectForbiddenShellCLI(inner); ok {
						return forbidden, true
					}
					i = nextIdx
					continue
				}
				word.WriteByte(ch)
				i++
			case '`':
				inner, nextIdx := extractBacktickSubst(script, i+1)
				if forbidden, ok := detectForbiddenShellCLI(inner); ok {
					return forbidden, true
				}
				i = nextIdx
			default:
				word.WriteByte(ch)
				i++
			}
		}

		tok := word.String()
		if tok == "" {
			continue
		}

		if expectCmd {
			if isShellEnvAssignment(tok) {
				continue
			}
			if isShellCommandPrefix(tok) {
				inWrapper = true
				continue
			}
			if inWrapper && strings.HasPrefix(tok, "-") {
				continue
			}
			inWrapper = false
			if forbidden, ok := matchForbiddenForgeCLI(tok); ok {
				return forbidden, true
			}
			expectCmd = false
		}
	}

	return "", false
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
		if i == 0 {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_') {
				return false
			}
		} else {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
				return false
			}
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

func matchForbiddenForgeCLI(tok string) (string, bool) {
	base := path.Base(tok)
	if base == "gh" || base == "tea" {
		return base, true
	}
	return "", false
}
