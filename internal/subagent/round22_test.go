package subagent

import (
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestBuildPiArgs_RejectsSessionIDWithoutSessionDir(t *testing.T) {
	cfg := config.Default().Sideload.Subagent
	cfg.Enabled = true
	cfg.SessionDir = ""
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	eng, err := NewEngine(cfg, t.TempDir(), outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	_, err = eng.BuildPiArgs(RunRequest{
		Mode:      ModeDispatch,
		WorkDir:   t.TempDir(),
		Prompt:    "hello",
		SessionID: "sess-123",
	})
	if err == nil || !strings.Contains(err.Error(), "session_dir") {
		t.Fatalf("expected error requiring subagent.session_dir when session_id is set, got: %v", err)
	}
}
