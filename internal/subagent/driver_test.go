package subagent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

type stubDriver struct {
	name   string
	binary string
	args   []string
	parsed ParsedOutput
}

func (s *stubDriver) Name() string   { return s.name }
func (s *stubDriver) Binary() string { return s.binary }
func (s *stubDriver) BuildArgs(_ RunRequest, _ DriverBuildOptions) ([]string, error) {
	return append([]string(nil), s.args...), nil
}
func (s *stubDriver) ParseOutput(_ []byte) ParsedOutput {
	return s.parsed
}

func TestPiDriverAndFormatParsedSummary(t *testing.T) {
	drv := NewPiDriver("")
	if drv.Name() != "pi" {
		t.Fatalf("expected driver name pi, got %q", drv.Name())
	}
	if drv.Binary() != "pi" {
		t.Fatalf("expected default binary pi, got %q", drv.Binary())
	}

	args, err := drv.BuildArgs(RunRequest{
		Mode:   ModeReview,
		Prompt: "audit this diff",
	}, DriverBuildOptions{
		DefaultProvider: "openai",
		DefaultModel:    "gpt-5",
		ReviewProvider:  "anthropic",
		ReviewModel:     "claude-sonnet",
	})
	if err != nil {
		t.Fatalf("BuildArgs(review): %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{"--mode json", "--tools " + ReadOnlyPiTools, "--no-session", "--provider anthropic", "--model claude-sonnet"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in args %q", want, joined)
		}
	}

	summary := FormatParsedSummary(ParsedOutput{
		SessionID:    "sess-1",
		StopReason:   "stop",
		ToolCalls:    []string{"read", "grep", "read"},
		ErrorMessage: "warn",
		FinalText:    "all good",
	})
	for _, want := range []string{
		"Session ID: sess-1",
		"Stop Reason: stop",
		"Tool Calls: read, grep",
		"Error: warn",
		"Final Output:\nall good",
	} {
		if !strings.Contains(summary, want) {
			t.Fatalf("expected %q in summary:\n%s", want, summary)
		}
	}
}

func TestEngineFormatSummaryUsesActiveDriver(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	eng.driver = &stubDriver{
		name:   "custom",
		binary: "custom-cli",
		parsed: ParsedOutput{
			SessionID:  "custom-sess",
			StopReason: "done",
			ToolCalls:  []string{"edit"},
			FinalText:  "custom driver output",
		},
	}

	got := eng.FormatSummary([]byte("ignored raw bytes"))
	for _, want := range []string{"Session ID: custom-sess", "Stop Reason: done", "Tool Calls: edit", "custom driver output"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in Engine.FormatSummary output:\n%s", want, got)
		}
	}
}

func TestEngineBeginShutdownAndDrain(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if eng.Name() != "subagent" {
		t.Fatalf("expected Name()=subagent, got %q", eng.Name())
	}

	// Register a simulated active run that exits when canceled.
	runCtx, runCancel := context.WithCancel(context.Background())
	unregister, err := eng.registerActiveRun(runCancel)
	if err != nil {
		t.Fatalf("registerActiveRun: %v", err)
	}
	go func() {
		<-runCtx.Done()
		unregister()
	}()

	drainCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if !eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to return true once active run exits")
	}

	// New runs must be rejected after BeginShutdown/Drain.
	if _, err := eng.PrepareCommand(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: t.TempDir(),
		Prompt:  "should be rejected",
	}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected shutting down error from PrepareCommand, got %v", err)
	}
	if _, err := eng.Run(context.Background(), RunRequest{
		Mode:    ModeReview,
		WorkDir: t.TempDir(),
		Prompt:  "should be rejected",
	}); err == nil || !strings.Contains(err.Error(), "shutting down") {
		t.Fatalf("expected shutting down error from Run, got %v", err)
	}
}

func TestEngineDrainReturnsFalseOnTimeout(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Simulate an active run that ignores cancellation until test cleanup.
	unregister, err := eng.registerActiveRun(func() {})
	if err != nil {
		t.Fatalf("registerActiveRun: %v", err)
	}
	defer unregister()

	drainCtx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if eng.Drain(drainCtx) {
		t.Fatalf("expected Drain to return false when active run does not finish before ctx expires")
	}
}
