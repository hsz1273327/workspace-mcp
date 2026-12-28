package runtime

import (
	"testing"
)

func TestParseCommaFieldsCSVBoundaries(t *testing.T) {
	fields, parts, err := parseCommaFields(`type=bind,"source=/tmp/a,b",target=/mnt/out,readonly`)
	if err != nil {
		t.Fatalf("expected valid quoted CSV mount spec to pass, got: %v", err)
	}
	if len(parts) != 4 {
		t.Fatalf("expected 4 CSV fields, got %d (%v)", len(parts), parts)
	}
	if fields["source"] != "/tmp/a,b" || fields["target"] != "/mnt/out" {
		t.Fatalf("unexpected parsed fields: %+v", fields)
	}

	for _, bad := range []string{
		`type=bind,source="/tmp/unterminated,target=/mnt`,
		"type=bind,source=/tmp/a\ntype=bind,source=/tmp/b",
		"type=bind,source=/tmp/a\r\ntarget=/mnt",
		"type=bind,source=/tmp/a,source=/tmp/b",
	} {
		if _, _, err := parseCommaFields(bad); err == nil {
			t.Fatalf("expected malformed CSV mount spec %q to fail closed", bad)
		}
	}
}
