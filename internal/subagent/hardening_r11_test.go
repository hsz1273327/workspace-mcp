package subagent

import (
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestEngineRedactMaxLen(t *testing.T) {
	longKey := "sk-" + strings.Repeat("X", 300)
	t.Setenv("TEST_R11_LONG_KEY", longKey)
	t.Setenv("TEST_R11_SHORT_KEY", "sk-short-key")

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		APIKeyEnvs: []string{"TEST_R11_SHORT_KEY", "TEST_R11_LONG_KEY"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if want := len(longKey) * security.JSONEscapeStreamOverlapFactor; eng.RedactMaxLen() != want {
		t.Fatalf("RedactMaxLen() = %d, want %d", eng.RedactMaxLen(), want)
	}

	var nilEng *Engine
	if got := nilEng.RedactMaxLen(); got != 0 {
		t.Fatalf("nil Engine.RedactMaxLen() = %d, want 0", got)
	}
}
