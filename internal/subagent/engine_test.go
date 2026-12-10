package subagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestParsePiJSONL(t *testing.T) {
	stream := strings.Join([]string{
		`{"type":"session","id":"sess-42"}`,
		`{"type":"tool_execution_start","toolName":"read"}`,
		`{"type":"tool_execution_start","toolName":"grep"}`,
		`{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"LGTM: no blockers found."}],"stopReason":"stop"}}`,
	}, "\n")

	parsed := ParsePiJSONL([]byte(stream))
	if parsed.SessionID != "sess-42" {
		t.Fatalf("expected session sess-42, got %q", parsed.SessionID)
	}
	if parsed.FinalText != "LGTM: no blockers found." {
		t.Fatalf("unexpected FinalText: %q", parsed.FinalText)
	}
	if parsed.StopReason != "stop" {
		t.Fatalf("unexpected StopReason: %q", parsed.StopReason)
	}
	if len(parsed.ToolCalls) != 2 || parsed.ToolCalls[0] != "read" || parsed.ToolCalls[1] != "grep" {
		t.Fatalf("unexpected ToolCalls: %v", parsed.ToolCalls)
	}

	// Plain text fallback
	plain := ParsePiJSONL([]byte("  plain error text  "))
	if plain.FinalText != "plain error text" || plain.EventCount != 0 {
		t.Fatalf("unexpected plain fallback: %+v", plain)
	}
}

func TestEngineDisabledAndMissingAPIKey(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{Enabled: false}, t.TempDir(), nil)
	if err != nil || eng != nil {
		t.Fatalf("expected nil engine when disabled, got (%v, %v)", eng, err)
	}

	_, err = NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		Binary:     "pi",
		APIKeyEnvs: []string{"TEST_MISSING_SUBAGENT_API_KEY_84"},
	}, t.TempDir(), nil)
	if err == nil || !strings.Contains(err.Error(), "TEST_MISSING_SUBAGENT_API_KEY_84") {
		t.Fatalf("expected missing api key error, got %v", err)
	}
}

func TestBuildPiArgsReviewAndDispatch(t *testing.T) {
	t.Setenv("TEST_PI_KEY_84", "sk-test-secret-key")
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:         true,
		Runtime:         "direct",
		Binary:          "pi",
		ProviderName:    "anthropic",
		Model:           "claude-sonnet",
		ReviewModel:     "claude-opus",
		SessionDir:      "/tmp/sessions",
		APIKeyEnvs:      []string{"TEST_PI_KEY_84"},
		DefaultTimeout:  config.Duration{Duration: time.Minute},
		MaxTimeout:      config.Duration{Duration: 5 * time.Minute},
		ReviewEnabled:   true,
		DispatchEnabled: true,
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	revArgs, err := eng.BuildPiArgs(RunRequest{Mode: ModeReview, Prompt: "Review diff"})
	if err != nil {
		t.Fatalf("BuildPiArgs(review): %v", err)
	}
	joinedRev := strings.Join(revArgs, " ")
	for _, want := range []string{"--mode json", "--tools " + ReadOnlyPiTools, "--no-session", "--provider anthropic", "--model claude-opus", "-- Review diff"} {
		if !strings.Contains(joinedRev, want) {
			t.Fatalf("review args missing %q: %q", want, joinedRev)
		}
	}

	dispArgs, err := eng.BuildPiArgs(RunRequest{Mode: ModeDispatch, Prompt: "Fix bug", SessionID: "sess_123"})
	if err != nil {
		t.Fatalf("BuildPiArgs(dispatch): %v", err)
	}
	joinedDisp := strings.Join(dispArgs, " ")
	for _, want := range []string{"--mode json", "--session-dir /tmp/sessions", "--session sess_123", "--model claude-sonnet"} {
		if !strings.Contains(joinedDisp, want) {
			t.Fatalf("dispatch args missing %q: %q", want, joinedDisp)
		}
	}
	if strings.Contains(joinedDisp, "--tools") {
		t.Fatalf("dispatch mode should not force read-only --tools: %q", joinedDisp)
	}

	if _, err := eng.BuildPiArgs(RunRequest{Mode: ModeDispatch, Prompt: "Fix", SessionID: "../escape"}); err == nil {
		t.Fatalf("expected invalid session_id error")
	}
}

func TestEngineDirectRunIsolationAndRedaction(t *testing.T) {
	dir := t.TempDir()
	mockPi := filepath.Join(dir, "mock-pi.sh")
	script := `#!/bin/sh
set -eu
printf '{"type":"session","id":"sess-mock-1"}\n'
printf '{"type":"tool_execution_start","toolName":"read"}\n'
printf '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"KEY=%s GH=%s ARGS=%s"}],"stopReason":"stop"}}\n' \
  "${TEST_PI_DIRECT_KEY_84:-}" "${GH_TOKEN:-}" "$*"
`
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}

	secret := "sk-ant-super-secret-84"
	t.Setenv("TEST_PI_DIRECT_KEY_84", secret)
	t.Setenv("GH_TOKEN", "ghp_must_not_reach_pi")

	outProc := security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"})
	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         mockPi,
		APIKeyEnvs:     []string{"TEST_PI_DIRECT_KEY_84"},
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, dir, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	res, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: dir,
		Prompt:  "Check code",
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("unexpected exit/timeout: %+v", res)
	}
	if res.SessionID != "sess-mock-1" {
		t.Fatalf("expected sess-mock-1, got %q", res.SessionID)
	}
	// Secret must have been injected into pi AND redacted before returning!
	if strings.Contains(res.FinalText, secret) || strings.Contains(res.RawOutput, secret) {
		t.Fatalf("API key leaked into result: %+v", res)
	}
	if !strings.Contains(res.FinalText, "KEY=[REDACTED]") {
		t.Fatalf("expected KEY=[REDACTED] proving injection + redaction, got %q", res.FinalText)
	}
	// Host GH_TOKEN must NOT have reached pi!
	if !strings.Contains(res.FinalText, "GH= ") {
		t.Fatalf("expected GH_TOKEN to be stripped before pi, got %q", res.FinalText)
	}
	// Read-only tools flag must be present in review mode!
	if !strings.Contains(res.FinalText, "--tools "+ReadOnlyPiTools) {
		t.Fatalf("expected read-only tools flag in review args, got %q", res.FinalText)
	}
}
