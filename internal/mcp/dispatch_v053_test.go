package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestDispatchSubagentEnforceWritePolicyErrorSurfaced(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(filepath.Join(repoRoot, "docs"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "docs", "readme.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatalf("write readme: %v", err)
	}

	// Mock subagent signals readiness in allowed docs/ and sleeps briefly so the test can
	// remove repoRoot before exit, forcing subagent.EnforceWritePolicy to fail on os.OpenRoot.
	mockPi := filepath.Join(wsRoot, "mock-pi-policy-err.sh")
	script := "#!/bin/sh\nset -eu\ncat >/dev/null\n: > docs/ready\nsleep 0.3\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"DONE\"}],\"stopReason\":\"stop\"}}\\n'\n"
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = wsRoot
	cfg.Workspace.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/acme/demo"})
	cfg.Sideload.Subagent.Enabled = true
	cfg.Sideload.Subagent.Runtime = "direct"
	cfg.Sideload.Subagent.Binary = mockPi
	cfg.Sideload.Subagent.SessionDir = t.TempDir()
	cfg.Sideload.Subagent.DispatchEnabled = true
	cfg.Sideload.Subagent.DefaultTimeout = config.Duration{Duration: 15 * time.Second}
	cfg.Sideload.Subagent.MaxTimeout = config.Duration{Duration: 30 * time.Second}
	cfg.Sideload.Subagent.Roles = map[string]config.SubagentRoleConfig{
		"docs-writer": {
			WritablePaths: []string{"docs/**"},
		},
	}

	guard, err := security.NewPathGuard(wsRoot, cfg.Workspace.AllowedProjects)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	wsSvc := workspace.NewService(guard)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	taskMgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 10,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	t.Cleanup(taskMgr.Shutdown)

	notifier := newCaptureNotifier()
	taskMgr.SetNotifier(notifier)

	subEng, err := subagent.NewEngine(cfg.Sideload.Subagent, wsRoot, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	authz := newTestAuthorizer(t, cfg, map[string]testClientPolicy{
		"dev-writer": {
			Role:                  security.RoleDeveloper,
			AllowSubagentDispatch: true,
			AllowedProjects:       []string{"github.com/acme/demo"},
		},
	})
	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatalf("NewCFJWTVerifier: %v", err)
	}
	srv, err := mustNewTestServer(t, Dependencies{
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
			"project": "github.com/acme/demo",
			"role":    "docs-writer",
			"prompt":  "Edit docs",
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
	readyPath := filepath.Join(repoRoot, "docs", "ready")
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, statErr := os.Stat(readyPath); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for mock subagent ready signal at %s", readyPath)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.RemoveAll(repoRoot); err != nil {
		t.Fatalf("RemoveAll(repoRoot): %v", err)
	}

	waitRes, err := taskMgr.WaitBG(context.Background(), taskID, 0, 32768, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	for _, want := range []string{"WRITE POLICY ENFORCEMENT FAILED", "policy_violation: true"} {
		if !strings.Contains(waitRes.Output, want) {
			t.Fatalf("expected %q in WaitBG output, got:\n%s", want, waitRes.Output)
		}
	}
	select {
	case ev := <-notifier.ch:
		for _, want := range []string{"WRITE POLICY ENFORCEMENT FAILED", "policy_violation: true"} {
			if !strings.Contains(ev.OutputTail, want) {
				t.Fatalf("expected %q in notification OutputTail, got:\n%s", want, ev.OutputTail)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for completion notification")
	}
}

func TestScopedDispatchBlocksSharedAssetsImportAndReviewHTTP(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	inboxDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(inboxDir, "sprite.png"), []byte("png"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = wsRoot
	cfg.Workspace.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/acme/demo"})
	cfg.Sideload.Assets.InboxDir = inboxDir
	cfg.Sideload.Subagent.Enabled = true
	cfg.Sideload.Subagent.Runtime = "direct"
	cfg.Sideload.Subagent.ReviewEnabled = true
	cfg.Sideload.Subagent.ReviewHTTP.BearerTokenEnv = "TEST_REVIEW_HTTP_TOKEN_V053"
	t.Setenv("TEST_REVIEW_HTTP_TOKEN_V053", "review-secret-token-v053")

	guard, err := security.NewPathGuard(wsRoot, cfg.Workspace.AllowedProjects)
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 32768, nil)
	wsSvc := workspace.NewService(guard)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	taskMgr := task.NewManager(guard, router, outProc, task.Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     30 * time.Second,
		MaxBGTasks:         4,
		Sandbox:            security.SandboxConfig{Mode: security.SandboxOff},
	})
	t.Cleanup(taskMgr.Shutdown)

	subEng, err := subagent.NewEngine(cfg.Sideload.Subagent, wsRoot, outProc)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := security.NewCFJWTVerifier(security.AuthOptions{LocalDevBypass: true})
	if err != nil {
		t.Fatal(err)
	}
	deps := Dependencies{
		Version:   "test",
		Config:    cfg,
		Auth:      verifier,
		Workspace: wsSvc,
		Tasks:     taskMgr,
		Subagent:  subEng,
	}

	releaseScoped, err := taskMgr.BeginScopedDispatch(repoRoot)
	if err != nil {
		t.Fatalf("BeginScopedDispatch: %v", err)
	}
	defer releaseScoped()

	// 1. Review HTTP endpoint MUST return 409 Conflict during scoped dispatch.
	h, err := NewReviewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewReviewHTTPHandler: %v", err)
	}
	body := bytes.NewBufferString(`{"project":"github.com/acme/demo","mode":"diff"}`)
	req := httptest.NewRequest(http.MethodPost, "/api/review", body)
	req.Header.Set("Authorization", "Bearer review-secret-token-v053")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected HTTP 409 Conflict during scoped dispatch, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. shared_assets(action=import) MUST be rejected during scoped dispatch.
	srv, err := mustNewTestServer(t, deps)
	if err != nil {
		t.Fatal(err)
	}
	t1, t2 := sdkmcp.NewInMemoryTransports()
	srvSess, err := srv.Connect(context.Background(), t1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srvSess.Close() }()
	cli := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-cli", Version: "1.0"}, nil)
	cliSess, err := cli.Connect(context.Background(), t2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cliSess.Close() }()
	res, err := cliSess.CallTool(context.Background(), &sdkmcp.CallToolParams{
		Name: "shared_assets",
		Arguments: map[string]any{
			"action": "import",
			"source": "inbox/sprite.png",
			"dest":   "github.com/acme/demo/sprite.png",
		},
	})
	if err == nil && (res == nil || !res.IsError) {
		t.Fatalf("expected shared_assets(action=import) to be rejected during scoped dispatch, got res=%+v", res)
	}
}

func TestStartExternalBGPropagatesEngineDrainCancelImmediately(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	tmpDir := t.TempDir()
	startedMarker := filepath.Join(tmpDir, "run-started")
	rmMarker := filepath.Join(tmpDir, "rm-called")
	fakeDocker := filepath.Join(tmpDir, "fake-docker")
	script := `#!/bin/sh
if [ "$1" = "run" ]; then
  echo started > "` + startedMarker + `"
  exec sleep 30
fi
if [ "$1" = "rm" ]; then
  echo rm > "` + rmMarker + `"
  exit 0
fi
exit 0
`
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake-docker: %v", err)
	}

	outProc := security.NewOutputProcessor("", 0, nil)
	subEng, err := subagent.NewEngine(config.SubagentConfig{
		Enabled:      true,
		Runtime:      "docker",
		DockerBinary: fakeDocker,
		DockerImage:  "example/subagent:test",
	}, wsRoot, outProc)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	taskMgr := task.NewManager(nil, nil, outProc, task.Limits{})
	defer taskMgr.Shutdown()

	var prepCmd *subagent.PreparedCommand
	bgInfo, err := taskMgr.StartExternalBG(task.ExternalBGOptions{
		IDPrefix:     "rev",
		Kind:         task.BGTaskKindReview,
		Project:      "github.com/acme/demo",
		WorkDir:      repoRoot,
		RepoRoot:     repoRoot,
		CommandLabel: "review_code[diff]: drain propagation test",
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			pc, prepErr := subEng.PrepareCommand(taskCtx, subagent.RunRequest{
				Mode:    subagent.ModeReview,
				WorkDir: repoRoot,
				Prompt:  "review",
			})
			if prepErr != nil {
				return nil, nil, prepErr
			}
			prepCmd = pc
			return pc.Cmd, pc.Cancel, nil
		},
		BeforeReap: func() { prepCmd.MarkReaped() },
		OnReaped:   func() { prepCmd.MarkReaped() },
		OnComplete: func(_ task.BGStatus) { prepCmd.Release() },
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, statErr := os.Stat(startedMarker); statErr == nil {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if _, statErr := os.Stat(startedMarker); statErr != nil {
		t.Fatalf("fake docker run did not start in time for task %s", bgInfo.ID)
	}

	// Drain the subagent engine directly without shutting down taskMgr first;
	// StartExternalBG must preserve the customCancel bridge so Drain tears down
	// the process and container immediately without falling back to the 2s WaitDelay.
	start := time.Now()
	drainCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if !subEng.Drain(drainCtx) {
		t.Fatalf("expected Engine.Drain to cancel StartExternalBG task and return true")
	}
	if elapsed := time.Since(start); elapsed >= 1500*time.Millisecond {
		t.Fatalf("expected immediate cancellation via preserved Cmd.Cancel (<1.5s), took %v", elapsed)
	}
	if _, statErr := os.Stat(rmMarker); statErr != nil {
		t.Fatalf("expected docker rm -f to be invoked via preserved Cmd.Cancel, marker missing: %v", statErr)
	}
}
