package mcp

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestBGTaskWaitProgressNotificationAndPerClientTimeout(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/mcp-wait"
	if err := os.MkdirAll(filepath.Join(root, "github.com", "org", "mcp-wait"), 0o755); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	output := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	tasks := task.NewManager(guard, router, output, task.Limits{
		DefaultSyncTimeout:     5 * time.Second,
		MaxSyncTimeout:         10 * time.Second,
		MaxBGTasks:             4,
		DefaultBGTimeout:       30 * time.Second,
		MaxBGTimeout:           time.Minute,
		DefaultBGWaitTimeout:   2 * time.Second,
		MaxBGWaitTimeout:       5 * time.Second,
		BGWaitProgressInterval: 80 * time.Millisecond,
	})
	t.Cleanup(tasks.Shutdown)

	authz, err := security.NewClientAuthorizer(map[string]security.ClientPolicy{
		"short-wait-client": {
			Role:             security.RoleDeveloper,
			MaxBGWaitTimeout: 400 * time.Millisecond,
		},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer: %v", err)
	}

	cfg := config.Default()
	cfg.Workspace.Root = root
	cfg.Auth.LocalDevBypass = true

	srv, err := NewServer(Dependencies{
		Version:    "test",
		Config:     cfg,
		Workspace:  workspace.NewService(guard),
		Tasks:      tasks,
		Authorizer: authz,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	var (
		mu       sync.Mutex
		progress []*sdkmcp.ProgressNotificationParams
	)
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "1.0"}, &sdkmcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *sdkmcp.ProgressNotificationClientRequest) {
			if req != nil && req.Params != nil {
				mu.Lock()
				progress = append(progress, req.Params)
				mu.Unlock()
			}
		},
	})

	st, ct := sdkmcp.NewInMemoryTransports()
	ctx := security.WithOAuthClientID(context.Background(), "short-wait-client")
	srvSession, err := srv.Connect(ctx, st, nil)
	if err != nil {
		t.Fatalf("srv.Connect: %v", err)
	}
	defer srvSession.Close()
	cliSession, err := client.Connect(ctx, ct, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer cliSession.Close()

	started, err := tasks.StartBG(proj, proj, "sleep 3", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	t.Cleanup(func() { _, _ = tasks.KillBG(started.ID) })

	t0 := time.Now()
	callRes, err := cliSession.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "bg_task",
		Meta: sdkmcp.Meta{"progressToken": "wait-tok-1"},
		Arguments: map[string]any{
			"action":           "wait",
			"id":               started.ID,
			"wait_timeout_sec": 30,
		},
	})
	elapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("CallTool(bg_task wait) failed: %v", err)
	}
	if callRes.IsError {
		t.Fatalf("expected non-error PollResult, got IsError=true: %+v", callRes.Content)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected per-client MaxBGWaitTimeout (400ms) to bound wait, took %v", elapsed)
	}
	if len(callRes.Content) == 0 {
		t.Fatalf("expected JSON content in PollResult")
	}
	tc, ok := callRes.Content[0].(*sdkmcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var poll task.PollResult
	if err := json.Unmarshal([]byte(tc.Text), &poll); err != nil {
		t.Fatalf("unmarshal PollResult: %v (raw=%q)", err, tc.Text)
	}
	if poll.Task.Status != task.BGStatusRunning {
		t.Fatalf("expected running task status, got %q", poll.Task.Status)
	}

	mu.Lock()
	gotProgress := len(progress)
	mu.Unlock()
	if gotProgress < 1 {
		t.Fatalf("expected at least 1 MCP notifications/progress heartbeat, got %d", gotProgress)
	}
	for _, p := range progress {
		if p.ProgressToken != "wait-tok-1" {
			t.Fatalf("expected progressToken=wait-tok-1, got %v", p.ProgressToken)
		}
	}
}
