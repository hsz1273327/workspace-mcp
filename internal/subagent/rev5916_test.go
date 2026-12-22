package subagent

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestEngineRedactParsedOutput_ClosesJSONEscapeBypass(t *testing.T) {
	secret := "sk-test_secret_5916"
	t.Setenv("TEST_REV5916_API_KEY", secret)

	outProc := security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY"})
	fakeBin := filepath.Join(t.TempDir(), "fake-pi")
	escaped := `sk-test\u005fsecret_5916`
	rawLine := `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"key=` + escaped + `"}]}}` + "\n"
	script := "#!/bin/sh\nprintf '%s\\n' '" + strings.TrimSpace(rawLine) + "'\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-pi: %v", err)
	}
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		Binary:     fakeBin,
		APIKeyEnvs: []string{"TEST_REV5916_API_KEY"},
	}, t.TempDir(), outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Raw line contains JSON-escaped secret that raw byte redaction cannot see.
	raw := []byte(`{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"key=` + escaped + `"}]}}` + "\n")
	if strings.Contains(string(eng.RedactSecrets(raw)), secret) {
		t.Fatalf("test setup invalid: raw byte redaction already matched escaped form")
	}

	summary := eng.FormatSummary(raw)
	if strings.Contains(summary, secret) {
		t.Fatalf("FormatSummary leaked decoded secret: %s", summary)
	}

	redacted := eng.redactParsedOutput(ParsedOutput{
		FinalText:    "final " + secret,
		SessionID:    "sess-" + secret,
		StopReason:   "err-" + secret,
		ErrorMessage: "msg-" + secret,
		ToolCalls:    []string{"read " + secret},
	})
	for name, val := range map[string]string{
		"FinalText":    redacted.FinalText,
		"SessionID":    redacted.SessionID,
		"StopReason":   redacted.StopReason,
		"ErrorMessage": redacted.ErrorMessage,
		"ToolCalls[0]": redacted.ToolCalls[0],
	} {
		if strings.Contains(val, secret) {
			t.Fatalf("redactParsedOutput leaked secret in %s: %q", name, val)
		}
	}

	// End-to-end Run with a fake script emitting the JSON-escaped secret.
	repo := t.TempDir()
	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: repo,
		Prompt:  "test",
		Timeout: 10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(res.FinalText, secret) {
		t.Fatalf("Engine.Run FinalText leaked JSON-escaped secret: %q", res.FinalText)
	}
}

func TestEnforceWritePolicy_DetectsNestedGitDirChmod(t *testing.T) {
	repo := t.TempDir()
	nestedGit := filepath.Join(repo, "vendor", ".git")
	if err := os.MkdirAll(nestedGit, 0o755); err != nil {
		t.Fatalf("mkdir vendor/.git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedGit, "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if err := os.Chmod(nestedGit, 0o700); err != nil {
		t.Fatalf("chmod vendor/.git: %v", err)
	}
	audit, err := EnforceWritePolicy(snap, repo, []string{"vendor/**"}, nil)
	if err == nil {
		t.Fatalf("expected error for unrestored nested .git chmod, got nil (audit=%+v)", audit)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true for nested .git chmod")
	}
}

func TestEnforceWritePolicy_DetectsAndRestoresRepoRootMode(t *testing.T) {
	repo := t.TempDir()
	if err := os.Chmod(repo, 0o755); err != nil {
		t.Fatalf("chmod repo 0755: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatalf("write a.txt: %v", err)
	}
	snap, err := CaptureWorkspaceSnapshot(repo)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}
	if err := os.Chmod(repo, 0o700); err != nil {
		t.Fatalf("chmod repo 0700: %v", err)
	}
	audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
	if err != nil {
		t.Fatalf("EnforceWritePolicy: %v (audit=%+v)", err, audit)
	}
	if !audit.PolicyViolation {
		t.Fatalf("expected PolicyViolation=true for repo root chmod")
	}
	st, err := os.Stat(repo)
	if err != nil {
		t.Fatalf("stat repo: %v", err)
	}
	if got := st.Mode().Perm(); got != 0o755 {
		t.Fatalf("expected repo root mode restored to 0755, got %o", got)
	}
}

func TestValidateReviewPaths_RejectsControlRunesAndDeduplicates(t *testing.T) {
	if _, err := ValidateReviewPaths([]string{"internal/\x1bfoo"}); err == nil {
		t.Fatalf("expected ESC control rune to be rejected")
	}
	if _, err := ValidateReviewPaths([]string{"internal/foo\tbar"}); err == nil {
		t.Fatalf("expected tab control rune to be rejected")
	}
	got, err := ValidateReviewPaths([]string{"internal/subagent", "./internal/subagent/", "internal/mcp"})
	if err != nil {
		t.Fatalf("ValidateReviewPaths: %v", err)
	}
	want := []string{"internal/subagent", "internal/mcp"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestShortRepoHash_Length128Bits(t *testing.T) {
	h := shortRepoHash("/workspaces/github.com/hsz1273327/workspace-mcp")
	if len(h) != 32 {
		t.Fatalf("expected 32 hex chars (128 bits), got %d (%q)", len(h), h)
	}
}
