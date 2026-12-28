package task

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func setupForgeMilestoneTestManager(t *testing.T) (*Manager, string) {
	t.Helper()
	if goruntime.GOOS == "windows" {
		t.Skip("shell stub test is Unix-only")
	}
	wsRoot := t.TempDir()
	for _, rel := range []string{"github.com/owner/repo", "gitea.example.com/org/app"} {
		if err := os.MkdirAll(filepath.Join(wsRoot, rel), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}

	binDir := t.TempDir()
	argvLog := filepath.Join(t.TempDir(), "argv.log")
	fakeGH := "#!/bin/sh\n" +
		"printf 'GH:%s\\n' \"$*\" >> \"" + argvLog + "\"\n" +
		"if [ \"${FAKE_CLI_FAIL:-}\" = \"1\" ]; then echo 'gh boom' >&2; exit 1; fi\n" +
		"if [ \"$1\" = \"issue\" ] && [ \"$2\" = \"view\" ]; then\n" +
		"  printf '%s' '{\"body\":\"Intro\\n<!-- workspace-mcp:checkpoints:start -->\\n- [ ] [dev] item1\\n<!-- workspace-mcp:checkpoints:end -->\\n\"}'\n" +
		"  exit 0\n" +
		"fi\n" +
		"echo '{\"ok\":true}'\n"
	fakeTea := "#!/bin/sh\n" +
		"printf 'TEA:%s\\n' \"$*\" >> \"" + argvLog + "\"\n" +
		"if [ \"${FAKE_CLI_FAIL:-}\" = \"1\" ]; then echo 'tea boom' >&2; exit 1; fi\n" +
		"if [ \"$1\" = \"issues\" ] && [ \"$3\" = \"--repo\" ] && [ \"$5\" = \"--output\" ]; then\n" +
		"  printf '%s' '{\"description\":\"Intro\\n<!-- workspace-mcp:checkpoints:start -->\\n- [ ] [dev] item1\\n<!-- workspace-mcp:checkpoints:end -->\\n\"}'\n" +
		"  exit 0\n" +
		"fi\n" +
		"echo 'tea ok'\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "tea"), []byte(fakeTea), 0o755); err != nil {
		t.Fatalf("write fake tea: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/owner/repo", "gitea.example.com/org/app"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)
	return mgr, argvLog
}

func readArgvLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read argv log: %v", err)
	}
	return string(b)
}

func TestForgeWorkflowMilestoneEditAndClose(t *testing.T) {
	mgr, argvLog := setupForgeMilestoneTestManager(t)
	ctx := context.Background()

	// Validation rejections before subprocess exec.
	invalidReqs := []ForgeWorkflowRequest{
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 3},                             // no fields
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 0, Title: "v0.6.0"},            // non-positive milestone_number
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 3, Title: "--flag"},            // flag injection
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 3, Title: "bad\nline"},         // newline
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 3, Description: "bad\x00desc"}, // NUL byte
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 3, DueOn: "2026/12/31"},        // bad date
		{Action: "milestone_edit", WorkDir: "github.com/owner/repo", MilestoneNumber: 3, State: "archived"},          // bad state
		{Action: "milestone_edit", WorkDir: "gitea.example.com/org/app", Milestone: "v0.6.0", Title: "renamed"},      // unsupported field on Gitea
		{Action: "milestone_edit", WorkDir: "gitea.example.com/org/app", State: "closed"},                            // missing milestone title on Gitea
		{Action: "milestone_edit", WorkDir: "gitea.example.com/org/app", Milestone: "--evil", State: "closed"},       // flag injection on Gitea
		{Action: "milestone_close", WorkDir: "github.com/owner/repo", MilestoneNumber: 0},                            // missing milestone_number
		{Action: "milestone_close", WorkDir: "gitea.example.com/org/app"},                                            // missing milestone title
		{Action: "milestone_close", WorkDir: "gitea.example.com/org/app", Milestone: "-bad"},                         // flag injection
		{Action: "create_milestone", WorkDir: "github.com/owner/repo", Title: "v1.0.0", Description: "has\x00nul"},   // NUL byte in create_milestone
	}
	for i, req := range invalidReqs {
		if _, err := mgr.RunForgeWorkflow(ctx, req); err == nil {
			t.Fatalf("case %d (%+v): expected validation error, got nil", i, req)
		}
	}

	// GitHub milestone_edit PATCH with all fields.
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:          "milestone_edit",
		WorkDir:         "github.com/owner/repo",
		MilestoneNumber: 4,
		Title:           "v0.6.0-rc1",
		Description:     "Updated goal",
		DueOn:           "2027-01-15",
		State:           "open",
	})
	if err != nil {
		t.Fatalf("gh milestone_edit failed: %v", err)
	}
	if res.Action != "milestone_edit" || res.MilestoneNumber != 4 {
		t.Fatalf("unexpected milestone_edit result: %+v", res)
	}
	logged := readArgvLog(t, argvLog)
	wantGH := "GH:api repos/owner/repo/milestones/4 -X PATCH -f title=v0.6.0-rc1 -f description=Updated goal -f due_on=2027-01-15T23:59:59Z -f state=open"
	if !strings.Contains(logged, wantGH) {
		t.Fatalf("expected %q in argv log, got:\n%s", wantGH, logged)
	}

	// GitHub milestone_close PATCH state=closed.
	res, err = mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:          "milestone_close",
		WorkDir:         "github.com/owner/repo",
		MilestoneNumber: 4,
	})
	if err != nil {
		t.Fatalf("gh milestone_close failed: %v", err)
	}
	if res.Action != "milestone_close" || res.MilestoneNumber != 4 {
		t.Fatalf("unexpected milestone_close result: %+v", res)
	}
	logged = readArgvLog(t, argvLog)
	if !strings.Contains(logged, "GH:api repos/owner/repo/milestones/4 -X PATCH -f state=closed") {
		t.Fatalf("expected gh milestone_close PATCH, got:\n%s", logged)
	}

	// Gitea milestone_edit state=open (reopen) and milestone_close.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:    "milestone_edit",
		WorkDir:   "gitea.example.com/org/app",
		Milestone: "v0.6.0",
		State:     "open",
	}); err != nil {
		t.Fatalf("tea milestone_edit reopen failed: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:    "milestone_close",
		WorkDir:   "gitea.example.com/org/app",
		Milestone: "v0.6.0",
	}); err != nil {
		t.Fatalf("tea milestone_close failed: %v", err)
	}
	logged = readArgvLog(t, argvLog)
	if !strings.Contains(logged, "TEA:milestones reopen --repo org/app v0.6.0") {
		t.Fatalf("expected tea milestones reopen, got:\n%s", logged)
	}
	if !strings.Contains(logged, "TEA:milestones close --repo org/app v0.6.0") {
		t.Fatalf("expected tea milestones close, got:\n%s", logged)
	}

	// CLI error propagation.
	t.Setenv("FAKE_CLI_FAIL", "1")
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:          "milestone_close",
		WorkDir:         "github.com/owner/repo",
		MilestoneNumber: 4,
	}); err == nil || !strings.Contains(err.Error(), "gh milestone_close failed") {
		t.Fatalf("expected gh milestone_close error propagation, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:    "milestone_edit",
		WorkDir:   "gitea.example.com/org/app",
		Milestone: "v0.6.0",
		State:     "closed",
	}); err == nil || !strings.Contains(err.Error(), "tea milestone_edit failed") {
		t.Fatalf("expected tea milestone_edit error propagation, got: %v", err)
	}
}

func TestForgeWorkflowIssueReopenAndEditEnhancements(t *testing.T) {
	mgr, argvLog := setupForgeMilestoneTestManager(t)
	ctx := context.Background()

	// issue_reopen validations.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_reopen", WorkDir: "github.com/owner/repo", IssueNumber: 0}); err == nil {
		t.Fatal("expected non-positive issue_number to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_reopen", WorkDir: "github.com/owner/repo", IssueNumber: 12, Body: "bad\x00body"}); err == nil {
		t.Fatal("expected NUL byte in issue_reopen body to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_reopen", WorkDir: "gitea.example.com/org/app", IssueNumber: 12, Body: "reopening"}); err == nil {
		t.Fatal("expected Gitea issue_reopen body comment to fail closed")
	}

	// GitHub issue_reopen with comment + Gitea issue_reopen without comment.
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_reopen",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 42,
		Body:        "Reopening for regression",
	})
	if err != nil || res.Action != "issue_reopen" || res.IssueNumber != 42 {
		t.Fatalf("gh issue_reopen failed: res=%+v err=%v", res, err)
	}
	res, err = mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_reopen",
		WorkDir:     "gitea.example.com/org/app",
		IssueNumber: 42,
	})
	if err != nil || res.Action != "issue_reopen" || res.IssueNumber != 42 {
		t.Fatalf("tea issue_reopen failed: res=%+v err=%v", res, err)
	}
	logged := readArgvLog(t, argvLog)
	if !strings.Contains(logged, "GH:issue reopen 42 --repo owner/repo --comment Reopening for regression") {
		t.Fatalf("expected gh issue reopen command, got:\n%s", logged)
	}
	if !strings.Contains(logged, "TEA:issues reopen 42 --repo org/app") {
		t.Fatalf("expected tea issues reopen command, got:\n%s", logged)
	}

	// issue_edit: milestone + remove_milestone conflict, Gitea remove_milestone, Gitea comma label.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:          "issue_edit",
		WorkDir:         "github.com/owner/repo",
		IssueNumber:     42,
		Milestone:       "v0.6.0",
		RemoveMilestone: true,
	}); err == nil {
		t.Fatal("expected milestone + remove_milestone conflict to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:          "issue_edit",
		WorkDir:         "gitea.example.com/org/app",
		IssueNumber:     42,
		RemoveMilestone: true,
	}); err == nil {
		t.Fatal("expected Gitea remove_milestone to fail closed")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_edit",
		WorkDir:     "gitea.example.com/org/app",
		IssueNumber: 42,
		AddLabels:   []string{"bug,extra"},
	}); err == nil {
		t.Fatal("expected Gitea comma-containing label to fail")
	}

	// GitHub issue_edit with remove_milestone.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:          "issue_edit",
		WorkDir:         "github.com/owner/repo",
		IssueNumber:     42,
		RemoveMilestone: true,
	}); err != nil {
		t.Fatalf("gh issue_edit remove_milestone failed: %v", err)
	}
	logged = readArgvLog(t, argvLog)
	if !strings.Contains(logged, "GH:issue edit 42 --repo owner/repo --remove-milestone") {
		t.Fatalf("expected gh issue edit --remove-milestone, got:\n%s", logged)
	}

	// Gitea issue_edit with title, milestone, labels, and checkpoint-preserving body.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:       "issue_edit",
		WorkDir:      "gitea.example.com/org/app",
		IssueNumber:  42,
		Title:        "Updated title",
		Milestone:    "v0.6.0",
		AddLabels:    []string{"enhancement", "v0.6"},
		RemoveLabels: []string{"triage"},
		Body:         "Updated intro\n<!-- workspace-mcp:checkpoints:start -->\n- [ ] [dev] item1\n<!-- workspace-mcp:checkpoints:end -->\n",
	}); err != nil {
		t.Fatalf("tea issue_edit failed: %v", err)
	}
	logged = readArgvLog(t, argvLog)
	if !strings.Contains(logged, "TEA:issues edit 42 --repo org/app --title Updated title --description Updated intro") ||
		!strings.Contains(logged, "--milestone v0.6.0 --add-labels enhancement,v0.6 --remove-labels triage") {
		t.Fatalf("expected tea issues edit args, got:\n%s", logged)
	}

	// Gitea issue_edit must still enforce standardized checkpoint anti-tampering.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_edit",
		WorkDir:     "gitea.example.com/org/app",
		IssueNumber: 42,
		Body:        "Tampered\n<!-- workspace-mcp:checkpoints:start -->\n- [x] [dev] item1\n<!-- workspace-mcp:checkpoints:end -->\n",
	}); err == nil || !strings.Contains(err.Error(), "standardized checkpoints") {
		t.Fatalf("expected Gitea issue_edit checkpoint tampering to be rejected, got: %v", err)
	}
}
