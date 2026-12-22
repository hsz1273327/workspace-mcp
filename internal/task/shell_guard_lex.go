package task

import (
	"path"
	"strconv"
	"strings"
)

// skipShellRedirection checks if script[start:] begins with a shell redirection operator
// (optional fd digits + `<`/`>`, or `&>`/`&>>`), skips the operator and its target word
// (scanning any command substitutions inside non-heredoc targets), records pending heredocs
// for `<<` / `<<-`, and returns the next index.
func skipShellRedirection(script string, start, depth int) (nextIdx int, isRedir bool, hd *pendingHeredoc, hereStr string, isHereStr bool, forbidden string, blocked bool) {
	n := len(script)
	i := start
	isHeredoc := false
	stripTabs := false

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
				if i < n && script[i] == '<' {
					// Here-string (<<<): not a heredoc.
					isHereStr = true
					i++
				} else {
					isHeredoc = true
					if i < n && script[i] == '-' {
						stripTabs = true
						i++
					}
				}
			}
		}
	} else {
		return start, false, nil, "", false, "", false
	}

	// Skip horizontal whitespace and line continuations between redirection operator and its target word.
	for i < n {
		if script[i] == ' ' || script[i] == '\t' || script[i] == '\r' {
			i++
			continue
		}
		if adv := lineContinuationLen(script, i); adv > 0 {
			i += adv
			continue
		}
		break
	}
	if i < n && !isShellDelimiter(script[i]) {
		if isHeredoc {
			delim, wordEnd, quoted := readHeredocDelimiter(script, i)
			return wordEnd, true, &pendingHeredoc{
				delimiter: delim,
				stripTabs: stripTabs,
				quoted:    quoted,
			}, "", false, "", false
		}
		word, wordEnd, _, fb, blk := readShellWord(script, i, depth)
		if blk {
			return wordEnd, true, nil, "", false, fb, true
		}
		if isHereStr {
			hereStr = word
		}
		i = wordEnd
	}
	return i, true, nil, hereStr, isHereStr, "", false
}

// readHeredocDelimiter reads the delimiter token following `<<` or `<<-`,
// stripping shell quotes and reporting whether any part of the delimiter was quoted.
func readHeredocDelimiter(script string, start int) (delim string, nextIdx int, quoted bool) {
	var b strings.Builder
	i := start
	n := len(script)

	for i < n {
		ch := script[i]
		if isShellDelimiter(ch) {
			break
		}
		switch ch {
		case '\\':
			if adv := lineContinuationLen(script, i); adv > 0 {
				i += adv
				continue
			}
			quoted = true
			i++
			if i < n {
				b.WriteByte(script[i])
				i++
			}
		case '\'':
			quoted = true
			i++
			for i < n && script[i] != '\'' {
				b.WriteByte(script[i])
				i++
			}
			if i < n {
				i++
			}
		case '"':
			quoted = true
			i++
			for i < n && script[i] != '"' {
				if script[i] == '\\' && i+1 < n {
					b.WriteByte(script[i+1])
					i += 2
					continue
				}
				b.WriteByte(script[i])
				i++
			}
			if i < n {
				i++
			}
		default:
			b.WriteByte(ch)
			i++
		}
	}
	return b.String(), i, quoted
}

// consumePendingHeredocs consumes one or more heredoc bodies queued on the preceding line.
// Quoted heredocs are skipped literally; unquoted heredocs are scanned only for unescaped
// command substitutions ($(...) and `...`) without treating body lines as shell commands.
func consumePendingHeredocs(script string, start int, heredocs []pendingHeredoc, depth int) (int, string, bool) {
	i := start
	n := len(script)

	for _, hd := range heredocs {
		bodyStart := i
		bodyEnd := n

		for i < n {
			lineStart := i
			for i < n && script[i] != '\n' {
				i++
			}
			lineEnd := i
			if i < n && script[i] == '\n' {
				i++
			}

			line := strings.TrimSuffix(script[lineStart:lineEnd], "\r")
			if hd.stripTabs {
				line = strings.TrimLeft(line, "\t")
			}
			if line == hd.delimiter {
				bodyEnd = lineStart
				break
			}
		}

		if bodyEnd > bodyStart {
			body := script[bodyStart:bodyEnd]
			if hd.asShellScript {
				if fb, ok := detectForbiddenShellCLIDepth(body, depth+1); ok {
					return i, fb, true
				}
			} else if !hd.quoted {
				if fb, ok := scanUnquotedHeredocBody(body, depth); ok {
					return i, fb, true
				}
			}
		}
	}

	return i, "", false
}

// lineContinuationLen returns the byte length of a POSIX/Bash backslash-newline
// line continuation starting at script[i] (2 for "\\n", 3 for "\\r\\n"), or 0.
func lineContinuationLen(s string, i int) int {
	if i >= len(s) || s[i] != '\\' {
		return 0
	}
	if i+1 < len(s) && s[i+1] == '\n' {
		return 2
	}
	if i+2 < len(s) && s[i+1] == '\r' && s[i+2] == '\n' {
		return 3
	}
	return 0
}

func stripUnquotedHeredocContinuations(body string) string {
	if !strings.Contains(body, "\\\n") && !strings.Contains(body, "\\\r\n") {
		return body
	}
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); {
		if adv := lineContinuationLen(body, i); adv > 0 {
			i += adv
			continue
		}
		if body[i] == '\\' && i+1 < len(body) {
			b.WriteByte(body[i])
			b.WriteByte(body[i+1])
			i += 2
			continue
		}
		b.WriteByte(body[i])
		i++
	}
	return b.String()
}

// scanUnquotedHeredocBody scans an unquoted heredoc body for unescaped command substitutions
// ($(...) and `...`) and recursively inspects their inner commands.
func scanUnquotedHeredocBody(body string, depth int) (string, bool) {
	body = stripUnquotedHeredocContinuations(body)
	i := 0
	n := len(body)
	for i < n {
		switch body[i] {
		case '\\':
			if i+1 < n {
				i += 2
				continue
			}
		case '$':
			if i+1 < n && body[i+1] == '(' {
				inner, after := extractCommandSubst(body, i+2)
				if fb, ok := detectForbiddenShellCLIDepth(inner, depth+1); ok {
					return fb, true
				}
				i = after
				continue
			}
		case '`':
			inner, after := extractBacktickSubst(body, i+1)
			if fb, ok := detectForbiddenShellCLIDepth(inner, depth+1); ok {
				return fb, true
			}
			i = after
			continue
		}
		i++
	}
	return "", false
}

func isShellDelimiter(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' ||
		ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == ')' ||
		ch == '<' || ch == '>'
}

// readShellWord parses one shell word starting at start, recursively scanning any embedded
// command substitutions ($(...) and `...`) and normalizing Bash ANSI-C ($'...') / locale ($"...") quotes.
func readShellWord(script string, start int, depth int) (tok string, nextIdx int, hasSubst bool, forbidden string, blocked bool) {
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
			if adv := lineContinuationLen(script, i); adv > 0 {
				i += adv
				continue
			}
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
				if adv := lineContinuationLen(script, i); adv > 0 {
					i += adv
					continue
				}
				if script[i] == '\\' && i+1 < n {
					word.WriteByte(script[i+1])
					i += 2
					continue
				}
				if script[i] == '$' && i+1 < n && script[i+1] == '(' {
					hasSubst = true
					inner, afterSubst := extractCommandSubst(script, i+2)
					if fb, ok := detectForbiddenShellCLIDepth(inner, depth+1); ok {
						return "", afterSubst, true, fb, true
					}
					i = afterSubst
					continue
				}
				if script[i] == '`' {
					hasSubst = true
					inner, afterSubst := extractBacktickSubst(script, i+1)
					if fb, ok := detectForbiddenShellCLIDepth(inner, depth+1); ok {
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
				if fb, ok := detectForbiddenShellCLIDepth(inner, depth+1); ok {
					return "", afterSubst, true, fb, true
				}
				i = afterSubst
				continue
			}
			if i+1 < n && script[i+1] == '\'' {
				// Bash ANSI-C quoting: $'...' with \xHH, \NNN, \uHHHH, \UHHHHHHHH decoding.
				i += 2
				for i < n && script[i] != '\'' {
					if script[i] == '\\' && i+1 < n {
						decoded, nextPos := decodeANSICEscape(script, i)
						word.WriteString(decoded)
						i = nextPos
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
			if fb, ok := detectForbiddenShellCLIDepth(inner, depth+1); ok {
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

func matchForbiddenForgeCLI(tok string) (string, bool) {
	base := path.Base(tok)
	if base == "gh" || base == "tea" {
		return base, true
	}
	return "", false
}

// decodeANSICEscape decodes a single Bash $'...' escape sequence starting at script[i] == '\\'.
func decodeANSICEscape(script string, i int) (string, int) {
	n := len(script)
	if i+1 >= n {
		return "\\", i + 1
	}
	ch := script[i+1]
	switch ch {
	case 'a':
		return "\a", i + 2
	case 'b':
		return "\b", i + 2
	case 'e', 'E':
		return "\x1b", i + 2
	case 'f':
		return "\f", i + 2
	case 'n':
		return "\n", i + 2
	case 'r':
		return "\r", i + 2
	case 't':
		return "\t", i + 2
	case 'v':
		return "\v", i + 2
	case '\\', '\'', '"', '?':
		return string(ch), i + 2
	case 'x':
		j := i + 2
		for j < n && j < i+4 && isHexDigit(script[j]) {
			j++
		}
		if j > i+2 {
			if v, err := strconv.ParseUint(script[i+2:j], 16, 8); err == nil {
				return string([]byte{byte(v)}), j
			}
		}
		return "x", i + 2
	case 'u', 'U':
		maxDigits := 4
		if ch == 'U' {
			maxDigits = 8
		}
		j := i + 2
		for j < n && j < i+2+maxDigits && isHexDigit(script[j]) {
			j++
		}
		if j > i+2 {
			if v, err := strconv.ParseUint(script[i+2:j], 16, 32); err == nil {
				return string(rune(v)), j
			}
		}
		return string(ch), i + 2
	default:
		if ch >= '0' && ch <= '7' {
			j := i + 1
			for j < n && j < i+4 && script[j] >= '0' && script[j] <= '7' {
				j++
			}
			if v, err := strconv.ParseUint(script[i+1:j], 8, 8); err == nil {
				return string([]byte{byte(v)}), j
			}
		}
		return string(ch), i + 2
	}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
