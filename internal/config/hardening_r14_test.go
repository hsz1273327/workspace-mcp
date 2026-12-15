package config

import (
	"testing"
)

func TestParseSimpleYAML_ZeroIndentedSequencesAndEscapedQuotes_R14(t *testing.T) {
	raw := `
items:
- first
- second
nested:
  list:
  - alpha
  - beta
  sibling: true
quoted_double: "say \"hello\" #not-a-comment" # trailing comment
quoted_single: 'it''s #still-value' # trailing comment
`
	parsed, err := parseSimpleYAML(raw)
	if err != nil {
		t.Fatalf("parseSimpleYAML: %v", err)
	}

	items, ok := parsed["items"].([]any)
	if !ok || len(items) != 2 || items[0] != "first" || items[1] != "second" {
		t.Fatalf("unexpected top-level zero-indented items: %#v", parsed["items"])
	}

	nested, ok := parsed["nested"].(map[string]any)
	if !ok {
		t.Fatalf("expected nested map, got %#v", parsed["nested"])
	}
	list, ok := nested["list"].([]any)
	if !ok || len(list) != 2 || list[0] != "alpha" || list[1] != "beta" {
		t.Fatalf("unexpected nested zero-indented list: %#v", nested["list"])
	}
	if nested["sibling"] != true {
		t.Fatalf("expected nested.sibling=true, got %#v", nested["sibling"])
	}

	if got := parsed["quoted_double"]; got != `say "hello" #not-a-comment` {
		t.Fatalf("unexpected quoted_double: %q", got)
	}
	if got := parsed["quoted_single"]; got != `it's #still-value` {
		t.Fatalf("unexpected quoted_single: %q", got)
	}
}
