package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func writeBlockingMockPi(t *testing.T, path, releaseFile string) {
	t.Helper()
	//Why: ModeReview runs under read-only Landlock confinement, so the stub only
	// polls for releaseFile existence (read-only) rather than writing a marker file.
	script := "#!/bin/sh\nset -eu\ncat >/dev/null\nwhile [ ! -f '" + releaseFile + "' ]; do\n  sleep 0.05\ndone\nprintf '{\"type\":\"message_end\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"text\",\"text\":\"**Verdict**: APPROVE\\\\n**Findings**: None\"}],\"stopReason\":\"stop\"}}\\n'\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("write blocking mock pi: %v", err)
	}
}

func waitForActiveRepo(t *testing.T, check func() bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for repository review to become active")
}

// TestR6NonIsolatedReviewCodeRetainsWriteLockUntilCompletion verifies that a non-isolated
// async review_code (reading the live working tree without an isolated worktree) keeps the
// exclusive repo write lock held until completion, blocking concurrent repo writes and shell commands.
func TestR6NonIsolatedReviewCodeRetainsWriteLockUntilCompletion(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, false)
	releaseFile := filepath.Join(wsRoot, "github.com", "acme", "demo", ".review_release")
	writeBlockingMockPi(t, deps.Config.Subagent.Binary, releaseFile)

	authz, err := security.NewClientAuthorizer(map[string]security.ClientPolicy{
		"rev-allowed": {Role: security.RoleReviewer, AllowSubagentReview: true, AllowedProjects: []string{"github.com/acme/demo"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer: %v", err)
	}
	deps.Authorizer = authz

	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	cTransport, sTransport := sdkmcp.NewInMemoryTransports()
	ctx := security.WithOAuthClientID(context.Background(), "rev-allowed")
	sSession, err := srv.Connect(ctx, sTransport, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	defer func() { _ = sSession.Close() }()
	client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test", Version: "1.0"}, nil)
	cSession, err := client.Connect(ctx, cTransport, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	defer func() { _ = cSession.Close() }()

	// Omit head_ref so PrepareReview uses the live working tree (Isolated=false).
	res, err := cSession.CallTool(ctx, &sdkmcp.CallToolParams{
		Name: "review_code",
		Arguments: map[string]any{
			"work_dir": "github.com/acme/demo",
			"mode":     "full",
		},
	})
	if err != nil || res.IsError {
		t.Fatalf("review_code call failed: err=%v res=%+v", err, res)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*sdkmcp.TextContent).Text), &payload); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if isolated, _ := payload["isolated"].(bool); isolated {
		t.Fatalf("expected non-isolated review, got isolated=true")
	}
	taskID, _ := payload["task_id"].(string)
	if taskID == "" {
		t.Fatalf("missing task_id in response: %+v", payload)
	}

	// Concurrent repo write must be rejected while non-isolated review is active.
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelWrite()
	if rel, wErr := deps.Tasks.BeginRepoWriteActivityContext(writeCtx, "github.com/acme/demo"); wErr == nil {
		rel()
		t.Fatalf("expected concurrent BeginRepoWriteActivityContext to fail while non-isolated review_code is active")
	}
	if _, bashErr := deps.Tasks.RunBash(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo hi", 5*time.Second); bashErr == nil {
		t.Fatalf("expected concurrent RunBash to fail while non-isolated review_code is active")
	}

	// Release the review and verify lock is released cleanly on completion.
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	pollRes, waitErr := deps.Tasks.WaitBG(context.Background(), taskID, 0, 1024, 10*time.Second)
	if waitErr != nil {
		t.Fatalf("WaitBG failed: %v", waitErr)
	}
	if pollRes.Task.Status != "completed" {
		t.Fatalf("expected completed review task, got %s", pollRes.Task.Status)
	}

	rel, wErr := deps.Tasks.BeginRepoWriteActivityContext(context.Background(), "github.com/acme/demo")
	if wErr != nil {
		t.Fatalf("expected repo write lock to be released after non-isolated review completion, got: %v", wErr)
	}
	rel()
}

// TestR6NonIsolatedReviewHTTPRetainsWriteLock verifies that synchronous POST /v1/review
// without an isolated worktree retains the exclusive repo write lock across RunReview.
func TestR6NonIsolatedReviewHTTPRetainsWriteLock(t *testing.T) {
	deps, wsRoot := setupReviewTestDeps(t, true)
	releaseFile := filepath.Join(wsRoot, "github.com", "acme", "demo", ".http_review_release")
	writeBlockingMockPi(t, deps.Config.Subagent.Binary, releaseFile)

	h, err := NewReviewHTTPHandler(deps)
	if err != nil {
		t.Fatalf("NewReviewHTTPHandler: %v", err)
	}

	reqBody := `{"project":"github.com/acme/demo","mode":"full"}`
	req := httptest.NewRequest(http.MethodPost, "/v1/review", bytes.NewBufferString(reqBody))
	req.Header.Set("Authorization", "Bearer ci-secret-token-85")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(rec, req)
	}()

	waitForActiveRepo(t, func() bool {
		return len(deps.Tasks.ActiveRepoRoots()) > 0
	}, 5*time.Second)

	// Concurrent repo write must block/fail while non-isolated HTTP review is active.
	writeCtx, cancelWrite := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelWrite()
	if rel, wErr := deps.Tasks.BeginRepoWriteActivityContext(writeCtx, "github.com/acme/demo"); wErr == nil {
		rel()
		t.Fatalf("expected concurrent BeginRepoWriteActivityContext to be blocked during non-isolated POST /v1/review")
	}
	if _, bashErr := deps.Tasks.RunBash(context.Background(), "github.com/acme/demo", "github.com/acme/demo", "echo hi", 5*time.Second); bashErr == nil {
		t.Fatalf("expected concurrent RunBash to fail during non-isolated POST /v1/review")
	}

	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write release file: %v", err)
	}
	<-done
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200 from /v1/review, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "APPROVE") {
		t.Fatalf("unexpected /v1/review body: %s", rec.Body.String())
	}

	// Lock must be released after HTTP handler returns.
	rel, wErr := deps.Tasks.BeginRepoWriteActivityContext(context.Background(), "github.com/acme/demo")
	if wErr != nil {
		t.Fatalf("expected repo write lock to be released after /v1/review, got: %v", wErr)
	}
	rel()
}
