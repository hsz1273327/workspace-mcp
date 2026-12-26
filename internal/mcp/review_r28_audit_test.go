package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/task"
)

func TestTasksUIAPIOutputStripsTerminalEscapes(t *testing.T) {
	orig := tailBGAuthorizedFn
	t.Cleanup(func() { tailBGAuthorizedFn = orig })
	tailBGAuthorizedFn = func(_ *task.Manager, id string, _ int, _ func(task.BGTaskInfo) error) (*task.PollResult, error) {
		return &task.PollResult{
			Task:   task.BGTaskInfo{ID: id, Status: task.BGStatusCompleted},
			Output: "\x1b[32mhello\x1b[0m\r\nprogress 50%\rprogress 100%\n",
		}, nil
	}

	h := &tasksUIHandler{
		authz:    newTestAuthorizer(t, nil, nil),
		basePath: "/tasks",
	}
	req := httptest.NewRequest(http.MethodGet, "http://localhost/tasks/api/bg-r28", nil)
	rec := httptest.NewRecorder()
	h.handleAPITaskOutput(rec, req, "", "bg-r28")

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Output string `json:"output"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if strings.Contains(payload.Output, "\x1b") {
		t.Fatalf("expected ANSI escapes stripped, got %q", payload.Output)
	}
	if !strings.Contains(payload.Output, "hello") || !strings.Contains(payload.Output, "progress 100%") {
		t.Fatalf("unexpected cleaned output: %q", payload.Output)
	}
}
