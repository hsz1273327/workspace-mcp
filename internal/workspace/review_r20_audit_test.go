package workspace

import (
	"strings"
	"testing"
)

func TestFilterRGEnv_StripsSecretsAndRipgrepConfig_R20(t *testing.T) {
	in := []string{
		"PATH=/usr/bin:/bin",
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
		"TMPDIR=/tmp",
		"RIPGREP_CONFIG_PATH=/etc/evil-rg.conf",
		"OPENAI_API_KEY=sk-secret",
		"AWS_SECRET_ACCESS_KEY=aws-secret",
		"GITHUB_TOKEN=ghp_secret",
		"SSH_AUTH_SOCK=/tmp/ssh.sock",
	}
	got := filterRGEnv(in)
	seen := make(map[string]bool, len(got))
	for _, kv := range got {
		k, _, _ := strings.Cut(kv, "=")
		seen[k] = true
	}

	for _, want := range []string{"PATH", "LANG", "LC_ALL", "TZ", "TMPDIR"} {
		if !seen[want] {
			t.Fatalf("expected safe env %q to be preserved, got %v", want, got)
		}
	}
	for _, drop := range []string{
		"RIPGREP_CONFIG_PATH",
		"OPENAI_API_KEY",
		"AWS_SECRET_ACCESS_KEY",
		"GITHUB_TOKEN",
		"SSH_AUTH_SOCK",
	} {
		if seen[drop] {
			t.Fatalf("expected sensitive/untrusted env %q to be stripped, got %v", drop, got)
		}
	}
}
