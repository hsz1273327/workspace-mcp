package security

import (
	"strings"
	"testing"
)

func TestOutputProcessorFilterEnvStripsExactConfiguredNames(t *testing.T) {
	p := NewOutputProcessor("", 4096, []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"})
	p.AddExactRedactEnvNames("GITEA_PAT", "SMTP_PASS", "webhook_hmac", "MY_LLM_AUTH")

	in := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/dev",
		"GITEA_PAT=super-secret-gitea",
		"SMTP_PASS=super-secret-smtp",
		"WEBHOOK_HMAC=super-secret-hmac",
		"MY_LLM_AUTH=super-secret-llm",
		"GITHUB_TOKEN=keyword-secret",
	}
	filtered := p.FilterEnv(in)
	joined := strings.Join(filtered, "\n")

	for _, leaked := range []string{"GITEA_PAT=", "SMTP_PASS=", "WEBHOOK_HMAC=", "MY_LLM_AUTH=", "GITHUB_TOKEN="} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("FilterEnv leaked %q in %v", leaked, filtered)
		}
	}
	for _, kept := range []string{"PATH=/usr/bin:/bin", "HOME=/home/dev"} {
		if !strings.Contains(joined, kept) {
			t.Fatalf("FilterEnv unexpectedly stripped %q from %v", kept, filtered)
		}
	}
}
