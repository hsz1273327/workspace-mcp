package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

type captureNotifier struct {
	mu     sync.Mutex
	events []notify.TaskCompletionEvent
	ch     chan notify.TaskCompletionEvent
}

func newCaptureNotifier() *captureNotifier {
	return &captureNotifier{ch: make(chan notify.TaskCompletionEvent, 4)}
}

func (c *captureNotifier) NotifyTaskCompleted(_ context.Context, ev notify.TaskCompletionEvent) error {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
	c.ch <- ev
	return nil
}

func TestDispatchSubagentAsyncRBACSessionSummaryAndRedaction(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	mockPi := filepath.Join(wsRoot, "mock-pi-dispatch.sh")
	script := `#!/bin/sh
set -eu
PROMPT=$(cat)
printf '{"type":"session","id":"sess-disp-99"}\n'
printf '{"type":"tool_execution_start","toolName":"edit"}\n'
printf '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"DONE KEY=%s GH=%s ARGS=%s PROMPT=%s"}],"stopReason":"stop"}}\n' \
  "${TEST_DISP_API_KEY_86:-}" "${GH_TOKEN:-}" "$*" "$PROMPT"
`
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}

	secret := "sk-dispatch-secret-86"
	t.Setenv("TEST_DISP_API_KEY_86", secret)
	t.Setenv("GH_TOKEN", "ghp_control_only_86")

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = wsRoot
	cfg.Workspace.AllowedProjects = []string{"github.com/acme/demo"}
	cfg.Subagent.Enabled = true
	cfg.Subagent.Runtime = "direct"
	cfg.Subagent.Binary = mockPi
	cfg.Subagent.APIKeyEnvs = []string{"TEST_DISP_API_KEY_86"}
	cfg.Subagent.SessionDir = filepath.Join(wsRoot, ".pi-sessions")
	cfg.Subagent.ReviewEnabled = true
	cfg.Subagent.DispatchEnabled = true
	cfg.Subagent.DefaultTimeout = config.Duration{Duration: 15 * time.Second}
	cfg.Subagent.MaxTimeout = config.Duration{Duration: 30 * time.Second}

	guard, err := security.NewPathGuard(wsRoot, cfg.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, []string{"TOKEN", "SECRET", "KEY"})
	wsSvc := workspace.NewService(guard)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	taskMgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 10,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	t.Cleanup(taskMgr.Shutdown)

	notifier := newCaptureNotifier()
	taskMgr.SetNotifier(notifier)

	subEng, err := subagent.NewEngine(cfg.Subagent, wsRoot, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	authz, err := security.NewClientAuthorizer(map[string]security.ClientPolicy{
		"dev-writer": {
			Role:                  security.RoleDeveloper,
			AllowSubagentDispatch: true,
			AllowedProjects:       []string{"github.com/acme/demo"},
		},
		"rev-readonly": {
			Role:                security.RoleReviewer,
			AllowSubagentReview: true,
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer: %v", err)
	}

	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	srv, err := NewServer(Dependencies{
		Version:    "test",
		Config:     cfg,
		Auth:       verifier,
		Authorizer: authz,
		Workspace:  wsSvc,
		Tasks:      taskMgr,
		Subagent:   subEng,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	// 1. Developer with allow_subagent_dispatch=true dispatches async task with title + session_id.
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctxDev := security.WithOAuthClientID(context.Background(), "dev-writer")
	srvSess, err := srv.Connect(ctxDev, t1, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = srvSess.Close() }()

	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-dev", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctxDev, t2, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cliSess.Close() }()

	callRes, err := cliSess.CallTool(ctxDev, &sdkmcp.CallToolParams{
		Name: security.ToolDispatchSubagent,
		Arguments: map[string]any{
			"project":    "github.com/acme/demo",
			"title":      "#86 implement dispatch",
			"prompt":     "Implement feature X",
			"session_id": "sess_resume_1",
		},
	})
	if err != nil {
		t.Fatalf("CallTool(dispatch_subagent): %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(callRes.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
		t.Fatalf("unmarshal dispatch response: %v", err)
	}
	taskID, _ := payload["task_id"].(string)
	if !strings.HasPrefix(taskID, "sub-") {
		t.Fatalf("expected sub- task_id, got %+v", payload)
	}

	// Wait for completion via WaitBG and verify structured summary + redaction + isolation + session flag.
	waitRes, err := taskMgr.WaitBG(context.Background(), taskID, 0, 32768, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if waitRes.Task.Status != task.BGStatusCompleted {
		t.Fatalf("expected completed status, got %+v", waitRes.Task)
	}
	if strings.Contains(waitRes.Output, secret) {
		t.Fatalf("LLM API key leaked into poll output: %s", waitRes.Output)
	}
	for _, want := range []string{
		"=== SUBAGENT SUMMARY ===",
		"Session ID: sess-disp-99",
		"Tool Calls: edit",
		"KEY=[REDACTED]",
		"GH= ",
		"--session sess_resume_1",
		"PROMPT=Implement feature X",
	} {
		if !strings.Contains(waitRes.Output, want) {
			t.Fatalf("expected %q in WaitBG output, got:\n%s", want, waitRes.Output)
		}
	}

	// Verify completion notification received parsed structured summary (not raw JSONL).
	select {
	case ev := <-notifier.ch:
		if !strings.Contains(ev.Command, "#86 implement dispatch") {
			t.Fatalf("expected title in notification Command, got %q", ev.Command)
		}
		if !strings.Contains(ev.OutputTail, "Session ID: sess-disp-99") || !strings.Contains(ev.OutputTail, "Final Output:") {
			t.Fatalf("expected parsed subagent summary in notification OutputTail, got:\n%s", ev.OutputTail)
		}
		if strings.Contains(ev.OutputTail, `"type":"message_end"`) {
			t.Fatalf("notification OutputTail should contain parsed summary, not raw JSONL:\n%s", ev.OutputTail)
		}
		if strings.Contains(ev.OutputTail, secret) {
			t.Fatalf("LLM API key leaked into notification email")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for task completion notification")
	}

	// 2. Reviewer must NOT see or call dispatch_subagent.
	t3, t4 := sdkmcp.NewInMemoryTransports()
	ctxRev := security.WithOAuthClientID(context.Background(), "rev-readonly")
	srvSess2, err := srv.Connect(ctxRev, t3, nil)
	if err != nil {
		t.Fatalf("server connect rev: %v", err)
	}
	defer func() { _ = srvSess2.Close() }()
	cli2 := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-rev", Version: "1.0"}, nil)
	cliSess2, err := cli2.Connect(ctxRev, t4, nil)
	if err != nil {
		t.Fatalf("client connect rev: %v", err)
	}
	defer func() { _ = cliSess2.Close() }()

	revTools, err := cliSess2.ListTools(ctxRev, nil)
	if err != nil {
		t.Fatalf("rev ListTools: %v", err)
	}
	for _, tool := range revTools.Tools {
		if tool.Name == security.ToolDispatchSubagent {
			t.Fatalf("reviewer must not see dispatch_subagent")
		}
	}
	if _, err := cliSess2.CallTool(ctxRev, &sdkmcp.CallToolParams{
		Name: security.ToolDispatchSubagent,
		Arguments: map[string]any{
			"project": "github.com/acme/demo",
			"prompt":  "Should be denied",
		},
	}); err == nil {
		t.Fatalf("expected access denied for reviewer calling dispatch_subagent")
	}
}

func TestDispatchSubagentRoleExecModeCannotBeOverridden(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	mockPi := filepath.Join(wsRoot, "mock-pi.sh")
	if err := os.WriteFile(mockPi, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(wsRoot, []string{"github.com/acme/demo"})
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeAuto, nil, "devcontainer")
	mgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	subCfg := config.SubagentConfig{
		Enabled:         true,
		DispatchEnabled: true,
		Runtime:         "direct",
		Binary:          mockPi,
		DefaultTimeout:  config.Duration{Duration: 30 * time.Second},
		MaxTimeout:      config.Duration{Duration: time.Minute},
		Roles: map[string]config.SubagentRoleConfig{
			"isolated": {
				ExecMode:      "devcontainer",
				WritablePaths: []string{"docs/**"},
			},
		},
	}
	eng, err := subagent.NewEngine(subCfg, wsRoot, outProc)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Subagent: subCfg}
	srv, err := NewServer(Dependencies{
		Workspace: workspace.NewService(guard),
		Tasks:     mgr,
		Subagent:  eng,
		Config:    cfg,
	})
	if err != nil {
		t.Fatal(err)
	}

	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctx := context.Background()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvSess.Close() }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-cli", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliSess.Close() }()

	// Attempting to downgrade role-mandated exec_mode="devcontainer" to "subagent" MUST be rejected.
	res, callErr := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: security.ToolDispatchSubagent,
		Arguments: map[string]any{
			"project":   "github.com/acme/demo",
			"role":      "isolated",
			"exec_mode": "subagent",
			"prompt":    "Try to bypass role exec_mode",
		},
	})
	if callErr == nil && (res == nil || !res.IsError) {
		t.Fatalf("expected conflicting exec_mode override to be rejected, got res=%+v", res)
	}
}

func TestDispatchSubagentEmptyRuntimeFailsClosedForDevContainer(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, []string{"github.com/acme/demo"})
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeAuto, nil, "devcontainer")
	mgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
	})
	// Empty Runtime defaults to "docker" inside NewEngine and MUST fail closed for exec_mode="devcontainer".
	subCfg := config.SubagentConfig{
		Enabled:         true,
		DispatchEnabled: true,
		Runtime:         "",
		DockerImage:     "img:latest",
		DefaultTimeout:  config.Duration{Duration: 30 * time.Second},
		MaxTimeout:      config.Duration{Duration: time.Minute},
	}
	eng, err := subagent.NewEngine(subCfg, wsRoot, outProc)
	if err != nil {
		t.Fatal(err)
	}
	if got := eng.Config().Runtime; got != "docker" {
		t.Fatalf("expected normalized Config().Runtime=\"docker\", got %q", got)
	}
	cfg := &config.Config{Subagent: subCfg}
	srv, err := NewServer(Dependencies{
		Workspace: workspace.NewService(guard),
		Tasks:     mgr,
		Subagent:  eng,
		Config:    cfg,
	})
	if err != nil {
		t.Fatal(err)
	}
	t1, t2 := sdkmcp.NewInMemoryTransports()
	ctx := context.Background()
	srvSess, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvSess.Close() }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-cli", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliSess.Close() }()

	res, callErr := cliSess.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: security.ToolDispatchSubagent,
		Arguments: map[string]any{
			"project":   "github.com/acme/demo",
			"exec_mode": "devcontainer",
			"prompt":    "Run inside devcontainer",
		},
	})
	if callErr == nil && (res == nil || !res.IsError) {
		t.Fatalf("expected empty/docker runtime with exec_mode=devcontainer to fail closed, got res=%+v", res)
	}
	var errText strings.Builder
	if callErr != nil {
		errText.WriteString(callErr.Error())
	}
	if res != nil {
		for _, c := range res.Content {
			if tc, ok := c.(*sdkmcp.TextContent); ok {
				errText.WriteString(tc.Text)
			}
		}
	}
	if !strings.Contains(errText.String(), `subagent.runtime="direct"`) {
		t.Fatalf("expected fail-closed error mentioning subagent.runtime=\"direct\", got: %s", errText.String())
	}
}
