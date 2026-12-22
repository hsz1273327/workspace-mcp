package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestR14_StripYAMLCommentPreservesUnquotedHashInScalars(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "leading_comment", in: "# full line comment", want: ""},
		{name: "space_comment", in: "value # trailing comment", want: "value "},
		{name: "tab_comment", in: "value\t# trailing comment", want: "value\t"},
		{name: "url_fragment", in: "url: https://example.com/docs#section-1", want: "url: https://example.com/docs#section-1"},
		{name: "url_fragment_with_comment", in: "url: https://example.com/docs#sec # real comment", want: "url: https://example.com/docs#sec "},
		{name: "scalar_with_hash", in: "subject_prefix: [ws#1]", want: "subject_prefix: [ws#1]"},
		{name: "double_quoted_hash", in: `msg: "hello # world" # comment`, want: `msg: "hello # world" `},
		{name: "single_quoted_hash", in: `msg: 'hello # world' # comment`, want: `msg: 'hello # world' `},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := stripYAMLComment(tc.in)
			if got != tc.want {
				t.Fatalf("stripYAMLComment(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestR14_LoadPreservesUnquotedHashInConfigScalars(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := fmt.Sprintf(`
auth:
  local_dev_bypass: true
workspace:
  root: %q
assets:
  sync_payload: release#v1 # trailing comment
notifications:
  email:
    subject_prefix: [workspace#mcp]
`, dir)
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Assets.SyncPayload; got != "release#v1" {
		t.Fatalf("SyncPayload = %q, want %q", got, "release#v1")
	}
	if got := cfg.Notifications.Email.SubjectPrefix; got != "[workspace#mcp]" {
		t.Fatalf("SubjectPrefix = %q, want %q", got, "[workspace#mcp]")
	}
}
