package schema

import (
	"encoding/json"
	"testing"
)

func TestCompileAndValidate(t *testing.T) {
	raw := json.RawMessage(`{
		"type": "object",
		"properties": {
			"名称": {"type": "string", "minLength": 1},
			"count": {"type": "integer", "minimum": 1},
			"optional": {"type": ["string", "null"]}
		},
		"required": ["名称"],
		"additionalProperties": false
	}`)
	cs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile error = %v", err)
	}
	if err := cs.Validate(map[string]any{"名称": "ok", "count": float64(2), "optional": nil}); err != nil {
		t.Fatalf("Validate valid input failed: %v", err)
	}
	if err := cs.Validate(map[string]any{"count": float64(0)}); err == nil {
		t.Fatalf("expected invalid input to fail validation")
	}
}

func TestFailClosedSecurityGuards(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"unknown_keyword", `{"type":"object","x-unknown":true}`},
		{"external_ref", `{"$ref":"https://evil.example/schema.json"}`},
		{"dollar_id", `{"$id":"https://example.com/s","type":"object"}`},
		{"dynamic_ref", `{"$dynamicRef":"#meta"}`},
		{"vocabulary", `{"$vocabulary":{"https://example.com":true}}`},
		{"duplicate_key", `{"type":"object","type":"string"}`},
		{"duplicate_nested_prop", `{"type":"object","properties":{"a":{"type":"string"},"a":{"type":"number"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Compile(json.RawMessage(tc.raw)); err == nil {
				t.Fatalf("expected Compile(%s) to fail", tc.name)
			}
		})
	}
}

func TestCompileHintOnly(t *testing.T) {
	cs, err := CompileHintOnly(json.RawMessage(`{"type":"object","required":["id"]}`))
	if err != nil {
		t.Fatalf("CompileHintOnly error = %v", err)
	}
	if !cs.IsHintOnly() {
		t.Fatalf("expected IsHintOnly() == true")
	}
	if err := cs.Validate(map[string]any{}); err != nil {
		t.Fatalf("hint-only Validate should be no-op, got %v", err)
	}
}

func TestDraft202012ExtendedKeywords(t *testing.T) {
	raw := json.RawMessage(`{
		"type": "object",
		"properties": {
			"payload": {"type": "string", "contentEncoding": "base64", "contentMediaType": "application/json", "contentSchema": {"type": "object"}},
			"flag": {"type": "boolean"}
		},
		"dependentSchemas": {
			"flag": {"properties": {"detail": {"type": "string"}}, "required": ["detail"]}
		},
		"unevaluatedProperties": false
	}`)
	cs, err := Compile(raw)
	if err != nil {
		t.Fatalf("Compile extended Draft 2020-12 schema failed: %v", err)
	}
	if err := cs.Validate(map[string]any{"flag": true, "detail": "ok"}); err != nil {
		t.Fatalf("expected valid dependentSchemas object to pass, got %v", err)
	}
	if err := cs.Validate(map[string]any{"flag": true}); err == nil {
		t.Fatalf("expected missing dependentSchemas required field to fail")
	}
}
