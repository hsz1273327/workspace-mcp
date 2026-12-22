package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestForgeWorkflowIssueCloseDuplicate(t *testing.T) {
	wsRoot := t.TempDir()
	for _, rel := range []string{"github.com/owner/repo", "gitea.example.com/org/app"} {
		if err := os.MkdirAll(filepath.Join(wsRoot, rel), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}

	binDir := t.TempDir()
	argvLog := filepath.Join(t.TempDir(), "argv.log")
	fakeGH := "#!/bin/sh\n" +
		"printf 'CMD:%s\\n' \"$*\" >> \"" + argvLog + "\"\n" +
		"echo '{\"state\":\"closed\",\"state_reason\":\"duplicate\"}'\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, []string{"github.com/owner/repo", "gitea.example.com/org/app"})
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	defer mgr.Shutdown()

	ctx := context.Background()

	// Validation rejections before subprocess exec.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "github.com/owner/repo", IssueNumber: 181, DuplicateOf: -1}); err == nil {
		t.Fatal("expected negative duplicate_of to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "github.com/owner/repo", IssueNumber: 181, Reason: "duplicate", DuplicateOf: 181}); err == nil {
		t.Fatal("expected self-referencing duplicate_of to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "github.com/owner/repo", IssueNumber: 181, Reason: "completed", DuplicateOf: 215}); err == nil {
		t.Fatal("expected duplicate_of without reason=duplicate to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "gitea.example.com/org/app", IssueNumber: 181, DuplicateOf: 215}); err == nil {
		t.Fatal("expected Gitea duplicate_of to fail closed")
	}

	// GitHub duplicate close sends REST PATCH + comment.
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 181,
		Reason:      "duplicate",
		DuplicateOf: 215,
		Body:        "Merged scope.",
	})
	if err != nil {
		t.Fatalf("gh issue_close duplicate failed: %v", err)
	}
	if res.Action != "issue_close" || res.IssueNumber != 181 {
		t.Fatalf("unexpected result: %+v", res)
	}
	loggedBytes, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatalf("read argv log: %v", err)
	}
	logged := string(loggedBytes)
	if !strings.Contains(logged, "api repos/owner/repo/issues/181 -X PATCH -f state=closed -f state_reason=duplicate") {
		t.Fatalf("expected gh api PATCH duplicate call, got:\n%s", logged)
	}
	if !strings.Contains(logged, "issue comment 181 --repo owner/repo --body Duplicate of #215") {
		t.Fatalf("expected duplicate comment call, got:\n%s", logged)
	}
}
