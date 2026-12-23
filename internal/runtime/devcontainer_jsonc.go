package runtime

import "errors"

// stripJSONC removes // line comments, /* ... */ block comments, and trailing
// commas while preserving JSON string literals.
func stripJSONC(raw []byte) ([]byte, error) {
	noComments, err := stripJSONComments(raw)
	if err != nil {
		return nil, err
	}
	return stripTrailingCommas(noComments), nil
}

func stripJSONComments(raw []byte) ([]byte, error) {
	out := make([]byte, 0, len(raw))
	inString := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(raw) {
			switch raw[i+1] {
			case '/':
				for i < len(raw) && raw[i] != '\n' {
					i++
				}
				if i < len(raw) {
					out = append(out, raw[i])
				}
				continue
			case '*':
				i += 2
				closed := false
				for i+1 < len(raw) {
					if raw[i] == '*' && raw[i+1] == '/' {
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated block comment in JSONC")
				}
				i++ // skip the closing '/', the loop increment advances past it
				continue
			}
		}
		out = append(out, c)
	}
	return out, nil
}

func stripTrailingCommas(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString := false
	escaped := false
	var lastNonWS byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
				lastNonWS = '"'
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			//Why: Only strip a comma that follows a completed JSON value token so malformed
			// inputs like `[,1]` or `[ , ]` are rejected by json.Unmarshal instead of accepted.
			canTrail := lastNonWS != 0 && lastNonWS != '[' && lastNonWS != '{' && lastNonWS != ',' && lastNonWS != ':'
			if canTrail {
				j := i + 1
				for j < len(raw) && isJSONWhitespace(raw[j]) {
					j++
				}
				if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
					continue
				}
			}
		}
		out = append(out, c)
		if !isJSONWhitespace(c) {
			lastNonWS = c
		}
	}
	return out
}

func isJSONWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}
