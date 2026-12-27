package task_test

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestStartExternalBG_CompactLogPersistenceAndRedactionOrdering(t *testing.T) {
	const secret = "sk_live_compact_235_secret_token"
	escapedSecret := strings.ReplaceAll(secret, "_", `\u005f`)
	t.Setenv("TEST_COMPACT_235_API_KEY", secret)

	root := t.TempDir()
	logDir := t.TempDir()
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(logDir, 32768, []string{"TOKEN", "SECRET", "KEY"})
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultBGTimeout:     30 * time.Second,
		MaxBGTimeout:         time.Minute,
		DefaultBGWaitTimeout: 5 * time.Second,
		MaxBGWaitTimeout:     10 * time.Second,
		MaxBGTasks:           4,
		MaxRetainedBGTasks:   8,
	})

	eng, err := subagent.NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		APIKeyEnvs: []string{"TEST_COMPACT_235_API_KEY"},
	}, root, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	payload := strings.Join([]string{
		`{"type":"session","id":"sess-e2e-235"}`,
		`{"type":"message_update","assistantMessageEvent":{"type":"thinking_delta","delta":"tok1"}}`,
		`{"type":"message_update","assistantMessageEvent":{"type":"thinking_delta","delta":"tok2"}}`,
		`{"type":"tool_execution_start","toolCallId":"c1","toolName":"read","args":{"path":"a.go"}}`,
		`{"type":"tool_execution_end","toolCallId":"c1","toolName":"read","result":{"text":"leaked=` + secret + ` esc=` + escapedSecret + ` ` + strings.Repeat("Z", 4000) + `"}}`,
		`{"type":"message_end","message":{"role":"assistant","content":[{"type":"thinking","thinking":"secret=` + secret + ` ` + strings.Repeat("T", 1000) + `"},{"type":"text","text":"Verdict: APPROVE key=` + escapedSecret + `"}],"stopReason":"stop"}}`,
		`{"type":"agent_end","messages":[{"role":"user","content":"huge prompt"},{"role":"assistant","content":[{"type":"text","text":"Verdict: APPROVE key=` + escapedSecret + `"}],"stopReason":"stop"}]}`,
	}, "\n")

	payloadFile := filepath.Join(t.TempDir(), "stream.jsonl")
	if err := os.WriteFile(payloadFile, []byte(payload), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	runCase := func(name string, preserveRaw bool) (string, string) {
		t.Helper()
		info, err := mgr.StartExternalBG(task.ExternalBGOptions{
			IDPrefix:     "rev",
			Project:      "github.com/example/repo",
			WorkDir:      root,
			CommandLabel: "compact-test-" + name,
			Timeout:      10 * time.Second,
			Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
				cmd := exec.CommandContext(taskCtx, "cat", payloadFile)
				return cmd, nil, nil
			},
			Redact:       eng.RedactSecrets,
			RedactMaxLen: eng.RedactMaxLen(),
			WrapOutput: func(dst io.Writer) task.WriteFlusher {
				if c := eng.NewLogCompactor(dst, preserveRaw); c != nil {
					return c
				}
				return nil
			},
			FormatSummary: eng.FormatSummary,
		})
		if err != nil {
			t.Fatalf("StartExternalBG(%s): %v", name, err)
		}
		res, err := mgr.WaitBGWithOptions(context.Background(), info.ID, 0, 32768, task.WaitBGOptions{
			WaitTimeout: 5 * time.Second,
			OutputMode:  task.BGOutputModeSummary,
		})
		if err != nil {
			t.Fatalf("WaitBG(%s): %v", name, err)
		}
		logBytes, err := os.ReadFile(info.LogPath)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", info.LogPath, err)
		}
		return res.Output, string(logBytes)
	}

	// 1. Production mode (compact enabled)
	summaryCompact, logCompact := runCase("compact", false)
	if strings.Contains(logCompact, secret) || strings.Contains(logCompact, escapedSecret) {
		t.Fatalf("compacted log leaked secret:\n%s", logCompact)
	}
	if strings.Contains(summaryCompact, secret) || strings.Contains(summaryCompact, escapedSecret) {
		t.Fatalf("summary leaked secret:\n%s", summaryCompact)
	}
	if strings.Contains(logCompact, `"type":"message_update"`) {
		t.Fatalf("compacted log should not contain message_update deltas:\n%s", logCompact)
	}
	for _, want := range []string{"Session ID: sess-e2e-235", "Stop Reason: stop", "Tool Calls: read", "Verdict: APPROVE key=[REDACTED]"} {
		if !strings.Contains(summaryCompact, want) {
			t.Fatalf("compacted summary missing %q:\n%s", want, summaryCompact)
		}
	}

	// 2. Debug mode (preserveRaw=true)
	_, logRaw := runCase("raw-debug", true)
	if strings.Contains(logRaw, secret) || strings.Contains(logRaw, escapedSecret) {
		t.Fatalf("raw debug log leaked secret:\n%s", logRaw)
	}
	if !strings.Contains(logRaw, `"type":"message_update"`) {
		t.Fatalf("raw debug log should preserve message_update deltas:\n%s", logRaw)
	}
	if len(logCompact) >= len(logRaw) {
		t.Fatalf("expected compacted log (%d B) < raw debug log (%d B)", len(logCompact), len(logRaw))
	}
}
