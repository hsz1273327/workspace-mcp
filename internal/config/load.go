package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Load reads configuration from a YAML or JSON file (if path is non-empty),
// applies environment variable overrides, and validates all security invariants.
func Load(path string) (*Config, error) {
	cfg := Default()
	var meta configLoadMeta
	if strings.TrimSpace(path) != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read config file %q: %w", path, err)
		}
		loadedMeta, err := unmarshalConfigWithMeta(path, raw, cfg)
		if err != nil {
			return nil, fmt.Errorf("parse config file %q: %w", path, err)
		}
		meta = loadedMeta
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	clampDerivedBGWaitDefaults(cfg, meta)

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func decodeStrictJSON(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return errors.New("unexpected trailing data in config")
	}
	return nil
}

type configLoadMeta struct {
	explicitMaxBGWaitTimeout     bool
	explicitDefaultBGWaitTimeout bool
}

func extractBGWaitMeta(root map[string]any) configLoadMeta {
	var meta configLoadMeta
	execRaw, ok := root["execution"]
	if !ok {
		return meta
	}
	execMap, ok := execRaw.(map[string]any)
	if !ok {
		return meta
	}
	_, meta.explicitMaxBGWaitTimeout = execMap["max_bg_wait_timeout"]
	_, meta.explicitDefaultBGWaitTimeout = execMap["default_bg_wait_timeout"]
	return meta
}

func unmarshalConfigWithMeta(path string, raw []byte, cfg *Config) (configLoadMeta, error) {
	ext := strings.ToLower(filepath.Ext(path))
	if ext == ".json" {
		if err := decodeStrictJSON(raw, cfg); err != nil {
			return configLoadMeta{}, err
		}
		var rawMap map[string]any
		if err := json.Unmarshal(raw, &rawMap); err == nil {
			return extractBGWaitMeta(rawMap), nil
		}
		return configLoadMeta{}, nil
	}
	// Support the structured YAML subset used by config.example.yaml without external deps.
	parsed, err := parseSimpleYAML(string(raw))
	if err != nil {
		return configLoadMeta{}, err
	}
	meta := extractBGWaitMeta(parsed)
	jsonBytes, err := json.Marshal(parsed)
	if err != nil {
		return configLoadMeta{}, err
	}
	return meta, decodeStrictJSON(jsonBytes, cfg)
}

// parseSimpleYAML parses the indented YAML mapping/list subset used by workspace-mcp config files.
func parseSimpleYAML(input string) (map[string]any, error) {
	lines := strings.Split(strings.ReplaceAll(input, "\r\n", "\n"), "\n")
	root := map[string]any{}

	type frame struct {
		indent int
		m      map[string]any
		list   *[]any
		key    string
		parent map[string]any
	}
	stack := []frame{{indent: -1, m: root}}

	for lineNo := 0; lineNo < len(lines); lineNo++ {
		rawLine := lines[lineNo]
		line := stripYAMLComment(rawLine)
		if strings.TrimSpace(line) == "" {
			continue
		}
		if hasLeadingTab(line) {
			return nil, fmt.Errorf("line %d: tab indentation is not supported in YAML config (use spaces)", lineNo+1)
		}
		indent := countLeadingSpaces(line)
		trimmed := strings.TrimSpace(line)

		isListItem := strings.HasPrefix(trimmed, "- ") || trimmed == "-"
		for len(stack) > 1 {
			cur := stack[len(stack)-1]
			if indent < cur.indent {
				stack = stack[:len(stack)-1]
				continue
			}
			if indent == cur.indent {
				// YAML allows block sequences at the same indentation level as their
				// parent mapping key (e.g. items: followed by - a).
				if isListItem && (cur.list != nil || (cur.parent != nil && len(cur.m) == 0)) {
					break
				}
				stack = stack[:len(stack)-1]
				continue
			}
			break
		}
		top := &stack[len(stack)-1]

		if isListItem {
			valStr := strings.TrimSpace(strings.TrimPrefix(trimmed, "-"))
			val := parseYAMLScalar(valStr)
			if top.list == nil {
				// Convert previously created empty placeholder map on parent into a slice.
				if top.parent == nil || top.key == "" {
					return nil, fmt.Errorf("line %d: unexpected list item", lineNo+1)
				}
				s := []any{val}
				top.parent[top.key] = s
				top.list = &s
				top.m = nil
			} else {
				*top.list = append(*top.list, val)
				top.parent[top.key] = *top.list
			}
			continue
		}

		key, valPart, ok := splitYAMLKeyValue(trimmed)
		if !ok || key == "" {
			return nil, fmt.Errorf("line %d: expected key: value", lineNo+1)
		}

		if top.m == nil {
			return nil, fmt.Errorf("line %d: cannot add key %q inside list", lineNo+1, key)
		}

		switch valPart {
		case "|", "|-":
			blockVal, nextIdx := parseYAMLLiteralBlock(lines, lineNo+1, indent, valPart == "|")
			top.m[key] = blockVal
			lineNo = nextIdx - 1
		case "":
			child := map[string]any{}
			top.m[key] = child
			stack = append(stack, frame{indent: indent, m: child, key: key, parent: top.m})
		default:
			top.m[key] = parseYAMLScalar(valPart)
		}
	}

	return root, nil
}

func splitYAMLKeyValue(trimmed string) (string, string, bool) {
	if len(trimmed) == 0 {
		return "", "", false
	}
	if trimmed[0] == '"' || trimmed[0] == '\'' {
		quote := trimmed[0]
		end := -1
		for i := 1; i < len(trimmed); i++ {
			if quote == '"' && trimmed[i] == '\\' && i+1 < len(trimmed) {
				i++
				continue
			}
			if trimmed[i] == quote {
				end = i
				break
			}
		}
		if end <= 0 {
			return "", "", false
		}
		rest := strings.TrimSpace(trimmed[end+1:])
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		rawKey := trimmed[:end+1]
		key := trimmed[1:end]
		if quote == '"' {
			if unq, err := strconv.Unquote(rawKey); err == nil {
				key = unq
			}
		}
		return strings.TrimSpace(key), strings.TrimSpace(rest[1:]), true
	}
	// Prefer ':' at end of line or followed by whitespace (supports unquoted host:port: keys).
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] == ':' && (i+1 == len(trimmed) || trimmed[i+1] == ' ' || trimmed[i+1] == '\t') {
			return strings.TrimSpace(trimmed[:i]), strings.TrimSpace(trimmed[i+1:]), i > 0
		}
	}
	colonIdx := strings.IndexByte(trimmed, ':')
	if colonIdx <= 0 {
		return "", "", false
	}
	return strings.TrimSpace(trimmed[:colonIdx]), strings.TrimSpace(trimmed[colonIdx+1:]), true
}

func parseYAMLLiteralBlock(lines []string, startIdx, parentIndent int, keepTrailingNewline bool) (string, int) {
	blockIndent := -1
	var collected []string
	i := startIdx
	for ; i < len(lines); i++ {
		raw := strings.TrimSuffix(lines[i], "\r")
		if strings.TrimSpace(raw) == "" {
			collected = append(collected, "")
			continue
		}
		ind := countLeadingSpaces(raw)
		if ind <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		strip := blockIndent
		if ind < strip {
			strip = ind
		}
		collected = append(collected, raw[strip:])
	}
	for len(collected) > 0 && collected[len(collected)-1] == "" {
		collected = collected[:len(collected)-1]
	}
	if len(collected) == 0 {
		return "", i
	}
	out := strings.Join(collected, "\n")
	if keepTrailingNewline {
		out += "\n"
	}
	return out, i
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		if inDouble && line[i] == '\\' && i+1 < len(line) {
			i++
			continue
		}
		switch line[i] {
		case '\'':
			if !inDouble {
				if inSingle && i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			//Why: Per YAML 1.2 §6.6, '#' starts a comment only at line start or when
			// preceded by whitespace; '#' inside an unquoted scalar (e.g. URL fragment) is literal.
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return line[:i]
			}
		}
	}
	return line
}

func hasLeadingTab(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ':
			continue
		case '\t':
			return true
		default:
			return false
		}
	}
	return false
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func parseYAMLScalar(s string) any {
	switch s {
	case "[]":
		return []any{}
	case "{}":
		return map[string]any{}
	case "true":
		return true
	case "false":
		return false
	case "null", "~":
		return nil
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return iv
	}
	return s
}
