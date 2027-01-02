package schema

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
)

const (
	// MaxSchemaBytes caps raw JSON schema size to prevent memory exhaustion.
	MaxSchemaBytes = 256 * 1024
	// MaxSchemaDepth caps JSON nesting depth during preflight inspection.
	MaxSchemaDepth = 32
)

var allowedKeywords = map[string]struct{}{
	"$schema":               {},
	"$defs":                 {},
	"$ref":                  {},
	"$comment":              {},
	"title":                 {},
	"description":           {},
	"default":               {},
	"deprecated":            {},
	"readOnly":              {},
	"writeOnly":             {},
	"examples":              {},
	"type":                  {},
	"enum":                  {},
	"const":                 {},
	"multipleOf":            {},
	"minimum":               {},
	"maximum":               {},
	"exclusiveMinimum":      {},
	"exclusiveMaximum":      {},
	"minLength":             {},
	"maxLength":             {},
	"pattern":               {},
	"format":                {},
	"items":                 {},
	"prefixItems":           {},
	"minItems":              {},
	"maxItems":              {},
	"uniqueItems":           {},
	"contains":              {},
	"minContains":           {},
	"maxContains":           {},
	"properties":            {},
	"patternProperties":     {},
	"additionalProperties":  {},
	"required":              {},
	"propertyNames":         {},
	"minProperties":         {},
	"maxProperties":         {},
	"dependentRequired":     {},
	"dependentSchemas":      {},
	"unevaluatedProperties": {},
	"unevaluatedItems":      {},
	"contentEncoding":       {},
	"contentMediaType":      {},
	"contentSchema":         {},
	"allOf":                 {},
	"anyOf":                 {},
	"oneOf":                 {},
	"not":                   {},
	"if":                    {},
	"then":                  {},
	"else":                  {},
}

var forbiddenExternalKeywords = map[string]struct{}{
	"$id":            {},
	"$dynamicRef":    {},
	"$dynamicAnchor": {},
	"$vocabulary":    {},
	"$anchor":        {},
}

// CompiledSchema is an immutable, pre-compiled JSON Schema validator with zero
// external network/file resolution.
type CompiledSchema struct {
	resolved *jsonschema.Resolved
	hintOnly bool
}

// Compile validates and compiles raw into an enforcing Draft 2020-12 validator.
func Compile(raw json.RawMessage) (*CompiledSchema, error) {
	return compile(raw, false)
}

// CompileHintOnly runs full syntax, duplicate-key, no-external-ref, and
// keyword-allowlist preflight checks on response_schema, returning a hint-only
// schema whose Validate is a no-op at runtime.
func CompileHintOnly(raw json.RawMessage) (*CompiledSchema, error) {
	return compile(raw, true)
}

func compile(raw json.RawMessage, hintOnly bool) (*CompiledSchema, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("schema: empty JSON schema")
	}
	if len(trimmed) > MaxSchemaBytes {
		return nil, fmt.Errorf("schema: schema size %d exceeds maximum %d bytes", len(trimmed), MaxSchemaBytes)
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("schema: root JSON schema must be a JSON object")
	}
	if err := preflightInspect(trimmed); err != nil {
		return nil, err
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return nil, fmt.Errorf("schema: unmarshal schema: %w", err)
	}
	//Why: Passing Loader: nil guarantees zero remote/filesystem $ref loading.
	resolved, err := s.Resolve(&jsonschema.ResolveOptions{
		Loader:           nil,
		ValidateDefaults: true,
	})
	if err != nil {
		return nil, fmt.Errorf("schema: resolve schema: %w", err)
	}
	return &CompiledSchema{resolved: resolved, hintOnly: hintOnly}, nil
}

// IsHintOnly reports whether this schema was compiled as hint-only (response_schema).
func (c *CompiledSchema) IsHintOnly() bool {
	return c != nil && c.hintOnly
}

// Validate checks val against the compiled schema (no-op for hint-only schemas).
func (c *CompiledSchema) Validate(val any) error {
	//Why: Fail closed on a nil receiver so callers omitting a nil check never
	// silently accept unvalidated inputs.
	if c == nil {
		return fmt.Errorf("schema: nil compiled schema")
	}
	if c.hintOnly {
		return nil
	}
	if c.resolved == nil {
		return fmt.Errorf("schema: uninitialized compiled schema")
	}
	return c.resolved.Validate(val)
}

// preflightInspect decodes raw strictly to reject duplicate object keys,
// forbidden external-ref keywords, and unknown keywords (Fail-Closed).
type preflightState struct {
	schemaPaths map[string]struct{}
	refs        []string
}

func escapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	return strings.ReplaceAll(tok, "/", "~1")
}

func preflightInspect(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	st := &preflightState{schemaPaths: make(map[string]struct{})}
	if err := inspectSchemaObject(dec, 0, "#", st); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("schema: unexpected trailing JSON content")
	}
	//Why: Verify every $ref resolves to a preflighted schema node rather than
	// arbitrary data keywords (e.g. #/$defs/foo/default) whose contents skipped
	// keyword allowlist inspection.
	for _, ref := range st.refs {
		if _, ok := st.schemaPaths[ref]; !ok {
			return fmt.Errorf("schema: $ref %q does not target a preflighted schema definition", ref)
		}
	}
	return nil
}

func inspectSchemaObject(dec *json.Decoder, depth int, ptr string, st *preflightState) error {
	if depth > MaxSchemaDepth {
		return fmt.Errorf("schema: nesting depth exceeds maximum %d", MaxSchemaDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: decode error: %w", err)
	}
	delim, ok := tok.(json.Delim)
	if !ok || delim != '{' {
		return fmt.Errorf("schema: expected JSON object")
	}
	return inspectSchemaObjectBody(dec, depth, ptr, st)
}

func inspectSchemaObjectBody(dec *json.Decoder, depth int, ptr string, st *preflightState) error {
	st.schemaPaths[ptr] = struct{}{}
	seen := make(map[string]struct{})
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("schema: decode key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("schema: expected string key")
		}
		if _, dup := seen[key]; dup {
			return fmt.Errorf("schema: duplicate key %q", key)
		}
		seen[key] = struct{}{}

		if _, blocked := forbiddenExternalKeywords[key]; blocked {
			return fmt.Errorf("schema: forbidden keyword %q", key)
		}
		if _, allowed := allowedKeywords[key]; !allowed {
			return fmt.Errorf("schema: unsupported keyword %q (Fail-Closed)", key)
		}
		if err := inspectKeywordValue(dec, key, depth+1, ptr+"/"+escapeJSONPointerToken(key), st); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: expected closing '}': %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
		return fmt.Errorf("schema: expected closing '}'")
	}
	return nil
}

func inspectKeywordValue(dec *json.Decoder, key string, depth int, ptr string, st *preflightState) error {
	switch key {
	case "$ref":
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("schema: invalid $ref: %w", err)
		}
		ref, ok := tok.(string)
		if !ok || !strings.HasPrefix(ref, "#/$defs/") {
			return fmt.Errorf("schema: $ref %q must be a local #/$defs/ reference", ref)
		}
		if strings.ContainsRune(ref, '%') {
			return fmt.Errorf("schema: $ref %q must not contain percent-encoding", ref)
		}
		st.refs = append(st.refs, ref)
		return nil
	case "$schema":
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("schema: invalid $schema: %w", err)
		}
		uri, ok := tok.(string)
		if !ok {
			return fmt.Errorf("schema: $schema must be a string")
		}
		if uri != "" && uri != "https://json-schema.org/draft/2020-12/schema" {
			return fmt.Errorf("schema: unsupported $schema dialect %q", uri)
		}
		return nil
	case "type":
		return inspectTypeKeywordValue(dec)
	case "properties", "patternProperties", "$defs", "dependentSchemas":
		return inspectSchemaMap(dec, depth, ptr, st)
	case "allOf", "anyOf", "oneOf", "prefixItems":
		return inspectSchemaArray(dec, depth, ptr, st)
	case "items", "additionalProperties", "contains", "propertyNames", "not", "if", "then", "else", "unevaluatedProperties", "unevaluatedItems", "contentSchema":
		return inspectSubschemaOrBool(dec, depth, ptr, st)
	default:
		return inspectArbitraryValue(dec, depth)
	}
}

func isValidJSONSchemaType(t string) bool {
	switch t {
	case "null", "boolean", "object", "array", "number", "string", "integer":
		return true
	default:
		return false
	}
}

func inspectTypeKeywordValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: invalid type: %w", err)
	}
	if s, ok := tok.(string); ok {
		if !isValidJSONSchemaType(s) {
			return fmt.Errorf("schema: unsupported type %q", s)
		}
		return nil
	}
	d, ok := tok.(json.Delim)
	if !ok || d != '[' {
		return fmt.Errorf("schema: type must be a primitive type string or array of primitive type strings")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		elem, err := dec.Token()
		if err != nil {
			return fmt.Errorf("schema: decode type array element: %w", err)
		}
		s, ok := elem.(string)
		if !ok || !isValidJSONSchemaType(s) {
			return fmt.Errorf("schema: unsupported type %v in type array", elem)
		}
		if _, dup := seen[s]; dup {
			return fmt.Errorf("schema: duplicate type %q in type array", s)
		}
		seen[s] = struct{}{}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: expected closing ']' for type array: %w", err)
	}
	if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
		return fmt.Errorf("schema: expected closing ']' for type array")
	}
	if len(seen) == 0 {
		return fmt.Errorf("schema: type array must not be empty")
	}
	return nil
}

func inspectSchemaMap(dec *json.Decoder, depth int, ptr string, st *preflightState) error {
	if depth > MaxSchemaDepth {
		return fmt.Errorf("schema: nesting depth exceeds maximum %d", MaxSchemaDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: decode map: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("schema: expected object map of subschemas")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("schema: decode property name: %w", err)
		}
		k, ok := kTok.(string)
		if !ok {
			return fmt.Errorf("schema: expected string property name")
		}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("schema: duplicate property key %q", k)
		}
		seen[k] = struct{}{}
		if err := inspectSubschemaOrBool(dec, depth+1, ptr+"/"+escapeJSONPointerToken(k), st); err != nil {
			return err
		}
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: expected closing '}': %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != '}' {
		return fmt.Errorf("schema: expected closing '}'")
	}
	return nil
}

func inspectSchemaArray(dec *json.Decoder, depth int, ptr string, st *preflightState) error {
	if depth > MaxSchemaDepth {
		return fmt.Errorf("schema: nesting depth exceeds maximum %d", MaxSchemaDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: decode array: %w", err)
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("schema: expected array of subschemas")
	}
	idx := 0
	for dec.More() {
		if err := inspectSubschemaOrBool(dec, depth+1, fmt.Sprintf("%s/%d", ptr, idx), st); err != nil {
			return err
		}
		idx++
	}
	endTok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: expected closing ']': %w", err)
	}
	if d, ok := endTok.(json.Delim); !ok || d != ']' {
		return fmt.Errorf("schema: expected closing ']'")
	}
	return nil
}

func inspectSubschemaOrBool(dec *json.Decoder, depth int, ptr string, st *preflightState) error {
	if depth > MaxSchemaDepth {
		return fmt.Errorf("schema: nesting depth exceeds maximum %d", MaxSchemaDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("schema: decode subschema: %w", err)
	}
	if _, isBool := tok.(bool); isBool {
		st.schemaPaths[ptr] = struct{}{}
		return nil
	}
	if d, ok := tok.(json.Delim); ok && d == '{' {
		return inspectSchemaObjectBody(dec, depth, ptr, st)
	}
	return fmt.Errorf("schema: subschema must be an object or boolean")
}

func inspectArbitraryValue(dec *json.Decoder, depth int) error {
	if depth > MaxSchemaDepth {
		return fmt.Errorf("schema: nesting depth exceeds maximum %d", MaxSchemaDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			k, ok := kTok.(string)
			if !ok {
				return fmt.Errorf("schema: expected string key")
			}
			if _, dup := seen[k]; dup {
				return fmt.Errorf("schema: duplicate key %q", k)
			}
			seen[k] = struct{}{}
			if err := inspectArbitraryValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	case '[':
		for dec.More() {
			if err := inspectArbitraryValue(dec, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
	default:
		return fmt.Errorf("schema: unexpected delimiter %v", d)
	}
}
