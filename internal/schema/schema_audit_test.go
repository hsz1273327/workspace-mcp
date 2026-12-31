package schema

import (
	"strings"
	"testing"
)

func TestAuditFailClosedEdgesAndRefTargeting(t *testing.T) {
	var nilSchema *CompiledSchema
	if err := nilSchema.Validate(map[string]any{"a": 1}); err == nil {
		t.Fatalf("nil CompiledSchema.Validate must fail closed")
	}
	var zeroSchema CompiledSchema
	if err := zeroSchema.Validate(map[string]any{"a": 1}); err == nil {
		t.Fatalf("zero-value CompiledSchema.Validate must fail closed")
	}

	// $ref pointing into arbitrary data keyword (#/$defs/foo/default) must be rejected.
	dataRefSchema := `{
		"type": "object",
		"$defs": {
			"foo": {
				"type": "string",
				"default": {"$id": "https://evil.example/schema"}
			}
		},
		"properties": {
			"x": {"$ref": "#/$defs/foo/default"}
		}
	}`
	if _, err := Compile([]byte(dataRefSchema)); err == nil {
		t.Fatalf("expected $ref into #/$defs/foo/default to be rejected")
	}

	// Valid local $defs ref must succeed.
	validRefSchema := `{
		"type": "object",
		"$defs": {"name": {"type": "string", "minLength": 1}},
		"properties": {"n": {"$ref": "#/$defs/name"}},
		"required": ["n"]
	}`
	cs, err := Compile([]byte(validRefSchema))
	if err != nil {
		t.Fatalf("valid local $defs schema failed: %v", err)
	}
	if err := cs.Validate(map[string]any{"n": "ok"}); err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}

	// Trailing JSON content must be rejected.
	if _, err := Compile([]byte(`{"type":"object"} {"extra":1}`)); err == nil {
		t.Fatalf("expected trailing JSON to be rejected")
	}

	// Oversized schema rejected.
	huge := `{"type":"string","description":"` + strings.Repeat("a", MaxSchemaBytes) + `"}`
	if _, err := Compile([]byte(huge)); err == nil {
		t.Fatalf("expected oversized schema to be rejected")
	}
}
