package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestSlowSyncAdvisoryThreshold(t *testing.T) {
	cases := []struct {
		name   string
		maxCap time.Duration
		want   time.Duration
	}{
		{name: "default 45s caps at 25s", maxCap: 45 * time.Second, want: 25 * time.Second},
		{name: "larger 60s caps at 25s", maxCap: 60 * time.Second, want: 25 * time.Second},
		{name: "lower 30s scales to 60%", maxCap: 30 * time.Second, want: 18 * time.Second},
		{name: "zero defaults to 25s", maxCap: 0, want: 25 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := slowSyncAdvisoryThreshold(tc.maxCap); got != tc.want {
				t.Fatalf("slowSyncAdvisoryThreshold(%s) = %s, want %s", tc.maxCap, got, tc.want)
			}
		})
	}
}

func TestBuildSlowSyncAdvisoryHint(t *testing.T) {
	if got := buildSlowSyncAdvisoryHint(nil, 45*time.Second); got != "" {
		t.Fatalf("nil result hint = %q, want empty", got)
	}
	// Fast command below threshold omits hint.
	fast := &task.SyncResult{DurationMs: 2000, TimedOut: false}
	if got := buildSlowSyncAdvisoryHint(fast, 45*time.Second); got != "" {
		t.Fatalf("fast command hint = %q, want empty", got)
	}
	// Slow command at threshold emits start_bg + bg_task advisory.
	slow := &task.SyncResult{DurationMs: 25000, TimedOut: false}
	slowHint := buildSlowSyncAdvisoryHint(slow, 45*time.Second)
	if !strings.Contains(slowHint, "start_bg") || !strings.Contains(slowHint, `bg_task(action="wait")`) {
		t.Fatalf("slow command hint missing expected guidance: %q", slowHint)
	}
	// Timed-out command with shorter parent deadline reports elapsed time, not maxSyncTimeout.
	timedOut := &task.SyncResult{DurationMs: 1200, TimedOut: true}
	timeoutHint := buildSlowSyncAdvisoryHint(timedOut, 45*time.Second)
	if !strings.Contains(timeoutHint, "1.2s") || strings.Contains(timeoutHint, "45s") {
		t.Fatalf("timed-out hint should report actual elapsed duration, got %q", timeoutHint)
	}
	if !strings.Contains(timeoutHint, "start_bg") || !strings.Contains(timeoutHint, `bg_task(action="wait")`) {
		t.Fatalf("timed-out hint missing expected guidance: %q", timeoutHint)
	}
}

func decodeSyncResponseJSON(t *testing.T, res *sdkmcp.CallToolResult) map[string]any {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatal("expected non-empty CallToolResult content")
	}
	tc, ok := res.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", res.Content[0])
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(tc.Text), &out); err != nil {
		t.Fatalf("unmarshal tool result: %v", err)
	}
	return out
}

func TestSyncCommandToolResult_CapabilityGate(t *testing.T) {
	cfg := config.Default()
	cfg.Workspace.Root = t.TempDir()

	slowRes := &task.SyncResult{ExitCode: 0, DurationMs: 26000, TimedOut: false, RuntimeMode: runtime.ModeDirect}
	fastRes := &task.SyncResult{ExitCode: 0, DurationMs: 500, TimedOut: false, RuntimeMode: runtime.ModeDirect}

	t.Run("authorized client gets hint on slow call", func(t *testing.T) {
		authz := newTestAuthorizer(t, cfg, map[string]testClientPolicy{
			"full-dev": {
				Role: security.RoleDeveloper,
			},
		})
		ctx := security.WithOAuthClientID(context.Background(), "full-dev")
		out := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, ctx, slowRes, 45*time.Second, authz))
		hint, _ := out["hint"].(string)
		if !strings.Contains(hint, "start_bg") || !strings.Contains(hint, `bg_task(action="wait")`) {
			t.Fatalf("expected hint for authorized client, got %q", hint)
		}
	})

	t.Run("authorized client omits hint on fast call", func(t *testing.T) {
		authz := newTestAuthorizer(t, cfg, map[string]testClientPolicy{
			"full-dev": {
				Role: security.RoleDeveloper,
			},
		})
		ctx := security.WithOAuthClientID(context.Background(), "full-dev")
		out := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, ctx, fastRes, 45*time.Second, authz))
		if _, exists := out["hint"]; exists {
			t.Fatalf("expected hint to be omitted on fast call, got %v", out["hint"])
		}
	})

	t.Run("client denied start_bg omits hint", func(t *testing.T) {
		authz := newTestAuthorizer(t, cfg, map[string]testClientPolicy{
			"no-start-bg": {
				Role:        security.RoleDeveloper,
				DeniedTools: []string{"start_bg"},
			},
		})
		ctx := security.WithOAuthClientID(context.Background(), "no-start-bg")
		out := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, ctx, slowRes, 45*time.Second, authz))
		if _, exists := out["hint"]; exists {
			t.Fatalf("expected hint omitted when start_bg is denied, got %v", out["hint"])
		}
	})

	t.Run("client denied bg_task omits hint", func(t *testing.T) {
		authz := newTestAuthorizer(t, cfg, map[string]testClientPolicy{
			"no-bg-task": {
				Role:        security.RoleDeveloper,
				DeniedTools: []string{"bg_task"},
			},
		})
		ctx := security.WithOAuthClientID(context.Background(), "no-bg-task")
		out := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, ctx, slowRes, 45*time.Second, authz))
		if _, exists := out["hint"]; exists {
			t.Fatalf("expected hint omitted when bg_task is denied, got %v", out["hint"])
		}
	})

	t.Run("nil authorizer fails closed and omits hint", func(t *testing.T) {
		out := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, context.Background(), slowRes, 45*time.Second, nil))
		if _, exists := out["hint"]; exists {
			t.Fatalf("expected hint omitted when authorizer is nil, got %v", out["hint"])
		}
	})
}

func mustCallSyncToolResult(t *testing.T, ctx context.Context, res *task.SyncResult, maxSyncTimeout time.Duration, authz *security.ClientAuthorizer) *sdkmcp.CallToolResult {
	t.Helper()
	out, _, err := syncCommandToolResult(ctx, res, maxSyncTimeout, authz)
	if err != nil {
		t.Fatalf("syncCommandToolResult: %v", err)
	}
	return out
}

func TestRunBashAndPythonMCPTool_TimeoutAdvisoryEndToEnd(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	taskMgr := task.NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, task.Limits{
		DefaultSyncTimeout: 2 * time.Second,
		MaxSyncTimeout:     2 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 5,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	t.Cleanup(taskMgr.Shutdown)

	cfg := config.Default()
	cfg.Workspace.Root = wsRoot
	cfg.Auth.LocalDevBypass = true
	cfg.Execution.DefaultSyncTimeout = config.Duration{Duration: 2 * time.Second}
	cfg.Execution.MaxSyncTimeout = config.Duration{Duration: 2 * time.Second}

	authz := newTestAuthorizer(t, cfg, nil)
	// Fast command omits hint.
	fastRes, err := taskMgr.RunBash(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo fast", 2*time.Second)
	if err != nil {
		t.Fatalf("RunBash fast: %v", err)
	}
	fastJSON := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, context.Background(), fastRes, cfg.Execution.MaxSyncTimeout.Duration, authz))
	if _, exists := fastJSON["hint"]; exists {
		t.Fatalf("fast RunBash should omit hint, got %v", fastJSON["hint"])
	}

	// Timed-out command with generous margin emits hint.
	timeoutCtx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	toRes, err := taskMgr.RunBash(timeoutCtx, "github.com/acme/demo", "github.com/acme/demo", "sleep 5", 2*time.Second)
	if err != nil {
		t.Fatalf("RunBash timeout: %v", err)
	}
	if !toRes.TimedOut {
		t.Fatalf("expected timed_out=true, got false (duration_ms=%d)", toRes.DurationMs)
	}
	toJSON := decodeSyncResponseJSON(t, mustCallSyncToolResult(t, context.Background(), toRes, cfg.Execution.MaxSyncTimeout.Duration, authz))
	hint, _ := toJSON["hint"].(string)
	if !strings.Contains(hint, "start_bg") || !strings.Contains(hint, `bg_task(action="wait")`) {
		t.Fatalf("timed-out RunBash missing advisory hint: %q", hint)
	}
}
