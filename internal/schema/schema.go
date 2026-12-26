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
	if c == nil || c.hintOnly {
		return nil
	}
	if c.resolved == nil {
		return fmt.Errorf("schema: uninitialized compiled schema")
	}
	return c.resolved.Validate(val)
}

// preflightInspect decodes raw strictly to reject duplicate object keys,
// forbidden external-ref keywords, and unknown keywords (Fail-Closed).
func preflightInspect(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := inspectSchemaObject(dec, 0); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("schema: unexpected trailing JSON content")
	}
	return nil
}

func inspectSchemaObject(dec *json.Decoder, depth int) error {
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
		if err := inspectKeywordValue(dec, key, depth+1); err != nil {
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

func inspectKeywordValue(dec *json.Decoder, key string, depth int) error {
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
	case "properties", "patternProperties", "$defs", "dependentSchemas":
		return inspectSchemaMap(dec, depth)
	case "allOf", "anyOf", "oneOf", "prefixItems":
		return inspectSchemaArray(dec, depth)
	case "items", "additionalProperties", "contains", "propertyNames", "not", "if", "then", "else", "unevaluatedProperties", "unevaluatedItems", "contentSchema":
		return inspectSubschemaOrBool(dec, depth)
	default:
		return inspectArbitraryValue(dec, depth)
	}
}

func inspectSchemaMap(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("schema: expected object map of subschemas")
	}
	seen := make(map[string]struct{})
	for dec.More() {
		kTok, err := dec.Token()
		if err != nil {
			return err
		}
		k, ok := kTok.(string)
		if !ok {
			return fmt.Errorf("schema: expected string property name")
		}
		if _, dup := seen[k]; dup {
			return fmt.Errorf("schema: duplicate property key %q", k)
		}
		seen[k] = struct{}{}
		if err := inspectSubschemaOrBool(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func inspectSchemaArray(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := tok.(json.Delim); !ok || d != '[' {
		return fmt.Errorf("schema: expected array of subschemas")
	}
	for dec.More() {
		if err := inspectSubschemaOrBool(dec, depth+1); err != nil {
			return err
		}
	}
	_, err = dec.Token()
	return err
}

func inspectSubschemaOrBool(dec *json.Decoder, depth int) error {
	if depth > MaxSchemaDepth {
		return fmt.Errorf("schema: nesting depth exceeds maximum %d", MaxSchemaDepth)
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if _, isBool := tok.(bool); isBool {
		return nil
	}
	if d, ok := tok.(json.Delim); ok && d == '{' {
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
			if _, blocked := forbiddenExternalKeywords[k]; blocked {
				return fmt.Errorf("schema: forbidden keyword %q", k)
			}
			if _, allowed := allowedKeywords[k]; !allowed {
				return fmt.Errorf("schema: unsupported keyword %q (Fail-Closed)", k)
			}
			if err := inspectKeywordValue(dec, k, depth+1); err != nil {
				return err
			}
		}
		_, err = dec.Token()
		return err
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
