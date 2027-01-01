package schema

import (
	"strings"
	"testing"
)

func TestSchemaV061AuditGuards(t *testing.T) {
	t.Run("reject_percent_encoded_ref", func(t *testing.T) {
		raw := `{"type":"object","$defs":{"foo%2Fdefault":{"type":"string"}},"properties":{"x":{"$ref":"#/$defs/foo%2Fdefault"}}}`
		_, err := Compile([]byte(raw))
		if err == nil || !strings.Contains(err.Error(), "percent-encoding") {
			t.Fatalf("expected percent-encoding rejection, got %v", err)
		}
	})

	t.Run("reject_unsupported_dialect_allow_2020_12", func(t *testing.T) {
		if _, err := Compile([]byte(`{"$schema":"http://json-schema.org/draft-07/schema#","type":"object"}`)); err == nil {
			t.Fatal("expected unsupported dialect rejection")
		}
		if _, err := Compile([]byte(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}`)); err != nil {
			t.Fatalf("expected draft/2020-12 acceptance, got %v", err)
		}
	})

	t.Run("allow_boolean_subschemas", func(t *testing.T) {
		raw := `{"type":"object","additionalProperties":false,"properties":{"arr":{"type":"array","items":true}}}`
		if _, err := Compile([]byte(raw)); err != nil {
			t.Fatalf("expected boolean subschemas to compile, got %v", err)
		}
	})

	t.Run("depth_boundary_accept_and_reject", func(t *testing.T) {
		buildNested := func(levels int) []byte {
			var b strings.Builder
			for i := 0; i < levels; i++ {
				b.WriteString(`{"type":"object","properties":{"a":`)
			}
			b.WriteString(`{"type":"string"}`)
			for i := 0; i < levels; i++ {
				b.WriteString(`}}`)
			}
			return []byte(b.String())
		}
		// Each nesting level adds 2 depth steps (properties map + child schema).
		if _, err := Compile(buildNested(MaxSchemaDepth/2 - 1)); err != nil {
			t.Fatalf("expected under-limit nesting to pass, got %v", err)
		}
		if _, err := Compile(buildNested(MaxSchemaDepth)); err == nil || !strings.Contains(err.Error(), "nesting depth") {
			t.Fatalf("expected over-limit nesting depth rejection, got %v", err)
		}
	})
}
