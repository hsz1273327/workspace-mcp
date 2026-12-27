package config

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitCSVSpecBoundaries(t *testing.T) {
	got, err := splitCSV(`"a,b", c , "d""e", `)
	if err != nil {
		t.Fatalf("splitCSV valid quoted input failed: %v", err)
	}
	want := []string{"a,b", "c", `d"e`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("splitCSV() = %#v, want %#v", got, want)
	}

	if gotEmpty, err := splitCSV("   "); err != nil || gotEmpty != nil {
		t.Fatalf("splitCSV(blank) = (%#v, %v), want (nil, nil)", gotEmpty, err)
	}

	badInputs := []struct {
		name  string
		input string
	}{
		{name: "unterminated_quote", input: `"github.com,gitlab.com`},
		{name: "bare_quote_mid_field", input: `github.com,git"lab.com`},
		{name: "multi_line_records", input: "github.com,gitlab.com\ncodeberg.org"},
		{name: "quoted_multiline_lf", input: "\"a\nb\""},
		{name: "quoted_multiline_crlf", input: "\"a\r\nb\""},
	}
	for _, tc := range badInputs {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := splitCSV(tc.input); err == nil {
				t.Fatalf("expected splitCSV(%q) to fail closed, got nil error", tc.input)
			}
		})
	}
}

func TestApplyEnvCSVFailsClosedWithoutClearingAllowlists(t *testing.T) {
	cases := []struct {
		name   string
		envKey string
		val    string
	}{
		{name: "allowed_hosts_malformed_quote", envKey: "WORKSPACE_MCP_ALLOWED_HOSTS", val: `"example.com`},
		{name: "trusted_proxies_multiline", envKey: "WORKSPACE_MCP_TRUSTED_PROXIES", val: "127.0.0.1/32\n10.0.0.0/8"},
		{name: "allowed_clone_hosts_malformed_quote", envKey: "WORKSPACE_MCP_ALLOWED_CLONE_HOSTS", val: `"github.com`},
		{name: "host_aliases_malformed_quote", envKey: "WORKSPACE_MCP_HOST_ALIASES", val: `"corp=git.example.com`},
		{name: "always_notify_kinds_multiline", envKey: "WORKSPACE_MCP_NOTIFY_ALWAYS_KINDS", val: "review\ngit"},
		{name: "email_to_malformed_quote", envKey: "WORKSPACE_MCP_EMAIL_TO", val: `"ops@example.com`},
		{name: "oauth_allowed_subjects_quoted_multiline", envKey: "WORKSPACE_MCP_OAUTH_ALLOWED_SUBJECTS", val: "\"alice\nbob\""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &Config{}
			cfg.Server.AllowedHosts = []string{"existing.example.com"}
			cfg.Server.TrustedProxies = []string{"127.0.0.1/32"}
			cfg.Workspace.AllowedCloneHosts = []string{"github.com"}
			cfg.Notifications.Email.To = []string{"existing@example.com"}

			lookup := func(k string) (string, bool) {
				if k == tc.envKey {
					return tc.val, true
				}
				return "", false
			}
			err := ApplyEnv(cfg, lookup)
			if err == nil || !strings.Contains(err.Error(), tc.envKey) {
				t.Fatalf("expected ApplyEnv error referencing %s, got: %v", tc.envKey, err)
			}
			// Pre-existing allowlists must remain intact on fail-closed error.
			if !reflect.DeepEqual(cfg.Server.AllowedHosts, []string{"existing.example.com"}) {
				t.Fatalf("AllowedHosts mutated on error: %#v", cfg.Server.AllowedHosts)
			}
			if !reflect.DeepEqual(cfg.Workspace.AllowedCloneHosts, []string{"github.com"}) {
				t.Fatalf("AllowedCloneHosts mutated on error: %#v", cfg.Workspace.AllowedCloneHosts)
			}
		})
	}
}
