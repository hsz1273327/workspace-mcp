package mcp

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
)

func TestSubagentLogCompactorWrapper_LoggingLevelSwitch(t *testing.T) {
	eng, err := subagent.NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Nil subagent -> nil wrapper.
	if w := subagentLogCompactorWrapper(Dependencies{Config: &config.Config{}}); w != nil {
		t.Fatalf("expected nil wrapper when deps.Subagent is nil")
	}

	// logging.level == "debug" (case/whitespace-insensitive) -> preserves raw stream (returns nil).
	for _, level := range []string{"debug", "DEBUG", "  Debug  "} {
		deps := Dependencies{
			Config:   &config.Config{Logging: config.LoggingConfig{Level: level}},
			Subagent: eng,
		}
		if wrap := subagentLogCompactorWrapper(deps); wrap != nil {
			t.Fatalf("expected nil wrapper func for debug level %q", level)
		}
	}

	// Non-debug levels ("info", "", "warn") -> returns active compactor that drops message_update.
	for _, level := range []string{"info", "", "warn"} {
		deps := Dependencies{
			Config:   &config.Config{Logging: config.LoggingConfig{Level: level}},
			Subagent: eng,
		}
		wrap := subagentLogCompactorWrapper(deps)
		if wrap == nil {
			t.Fatalf("expected non-nil wrapper func for level %q", level)
		}
		var dst bytes.Buffer
		wf := wrap(&dst)
		if wf == nil {
			t.Fatalf("expected non-nil WriteFlusher for level %q", level)
		}
		_, _ = wf.Write([]byte(`{"type":"message_update","delta":"noise"}` + "\n" + `{"type":"session","id":"s1"}` + "\n"))
		_ = wf.Flush()
		if strings.Contains(dst.String(), "message_update") || !strings.Contains(dst.String(), `"id":"s1"`) {
			t.Fatalf("level %q unexpected compacted output: %s", level, dst.String())
		}
	}
}
