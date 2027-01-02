package config

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestClampDerivedBGWaitDefaultsWithExplicitMaxLowerThanDefault(t *testing.T) {
	raw := []byte(fmt.Sprintf(`
workspace:
  root: %q
auth:
  local_dev_bypass: true
execution:
  max_bg_wait_timeout: 10s
`, t.TempDir()))
	plan, err := LoadBytes(raw, "yaml")
	if err != nil {
		t.Fatalf("LoadBytes with explicit max_bg_wait_timeout=10s failed: %v", err)
	}
	cfg := plan.Config()
	if cfg.Execution.MaxBGWaitTimeout.Duration != 10*time.Second {
		t.Fatalf("MaxBGWaitTimeout = %v, want 10s", cfg.Execution.MaxBGWaitTimeout.Duration)
	}
	if cfg.Execution.DefaultBGWaitTimeout.Duration != 10*time.Second {
		t.Fatalf("DefaultBGWaitTimeout = %v, want 10s (clamped to explicit max)", cfg.Execution.DefaultBGWaitTimeout.Duration)
	}
}

func TestSchemaSubtreePathCaseInsensitive(t *testing.T) {
	root := t.TempDir()
	yamlCfg := []byte(fmt.Sprintf(`
workspace:
  root: %q
auth:
  local_dev_bypass: true
Sideload:
  Custom_API_Tools:
    - tool_name: demo
      url: http://127.0.0.1:18080
      endpoints:
        - name: submit
          method: POST
          path: /submit
          Body_Schema:
            type: object
            properties:
              字段:
                type: ["string", "null"]
                default: null
`, root))
	if _, err := LoadBytes(yamlCfg, "yaml"); err != nil {
		t.Fatalf("LoadBytes(yaml) with case-variant Body_Schema path failed: %v", err)
	}

	jsonCfg := []byte(fmt.Sprintf(`{
		"workspace": {"root": %q},
		"auth": {"local_dev_bypass": true},
		"Sideload": {
			"Custom_API_Tools": [{
				"tool_name": "demo",
				"url": "http://127.0.0.1:18080",
				"endpoints": [{
					"name": "submit",
					"method": "POST",
					"path": "/submit",
					"Body_Schema": {
						"type": "object",
						"properties": {
							"字段": {"type": ["string", "null"], "default": null}
						}
					}
				}]
			}]
		}
	}`, root))
	if _, err := LoadBytes(jsonCfg, "json"); err != nil {
		t.Fatalf("LoadBytes(json) with case-variant Body_Schema path failed: %v", err)
	}
}

func TestLoadBytesRejectsUnsupportedFormatEvenWhenEmpty(t *testing.T) {
	if _, err := LoadBytes(nil, "toml"); err == nil {
		t.Fatal("expected LoadBytes(nil, \"toml\") to return unsupported format error")
	}
	if _, err := LoadBytes([]byte("   "), "ini"); err == nil {
		t.Fatal("expected LoadBytes(whitespace, \"ini\") to return unsupported format error")
	}
}

func TestStringAllowlistRejectsNullElementsAndIllegalState(t *testing.T) {
	var a StringAllowlist
	if err := json.Unmarshal([]byte(`["ok", null]`), &a); err == nil {
		t.Fatal("expected StringAllowlist.UnmarshalJSON to reject null array element")
	}
	if err := yaml.Unmarshal([]byte("- ok\n- null\n"), &a); err == nil {
		t.Fatal("expected StringAllowlist.UnmarshalYAML to reject null sequence element")
	}

	// Valid explicit and deny-all forms must still decode cleanly.
	if err := json.Unmarshal([]byte(`["a", "b"]`), &a); err != nil {
		t.Fatalf("UnmarshalJSON valid explicit failed: %v", err)
	}
	if a.Mode() != AllowlistExplicit || len(a.Items()) != 2 {
		t.Fatalf("unexpected explicit allowlist: mode=%v items=%v", a.Mode(), a.Items())
	}
	if err := yaml.Unmarshal([]byte("[]"), &a); err != nil {
		t.Fatalf("UnmarshalYAML [] failed: %v", err)
	}
	if a.Mode() != AllowlistDenyAll {
		t.Fatalf("expected AllowlistDenyAll, got %v", a.Mode())
	}

	// Validate illegal mode/item combinations.
	for _, bad := range []StringAllowlist{
		{mode: AllowlistUnrestricted, items: []string{"x"}},
		{mode: AllowlistDenyAll, items: []string{"x"}},
		{mode: AllowlistExplicit, items: nil},
		{mode: AllowlistMode(99)},
	} {
		if err := bad.Validate(); err == nil {
			t.Fatalf("expected StringAllowlist%+v.Validate() to fail", bad)
		}
	}
}
