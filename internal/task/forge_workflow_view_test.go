package task

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestForgeWorkflowViewActionsAvoidDeprecatedProjectCards(t *testing.T) {
	if strings.Contains(ghIssueViewJSONFields, "projectCards") || strings.Contains(ghIssueViewJSONFields, "projectItems") {
		t.Fatalf("ghIssueViewJSONFields must not include deprecated classic project fields: %s", ghIssueViewJSONFields)
	}
	if strings.Contains(ghPRViewJSONFields, "projectCards") || strings.Contains(ghPRViewJSONFields, "projectItems") {
		t.Fatalf("ghPRViewJSONFields must not include deprecated classic project fields: %s", ghPRViewJSONFields)
	}

	wsRoot := t.TempDir()
	ghRepo := filepath.Join(wsRoot, "github.com", "owner", "repo")
	giteaRepo := filepath.Join(wsRoot, "gitea.example.com", "org", "app")
	for _, d := range []string{ghRepo, giteaRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	stateDir := t.TempDir()
	binDir := t.TempDir()
	ghLog := filepath.Join(stateDir, "gh.log")
	teaLog := filepath.Join(stateDir, "tea.log")

	ghScript := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + ghLog + `"
if [ "$1" = "issue" ] && [ "$2" = "view" ]; then
  if [ "$3" = "999" ]; then
    echo "issue not found" >&2
    exit 1
  fi
  case "$*" in
    *"--json "*) ;;
    *) echo "missing --json flag" >&2; exit 2 ;;
  esac
  case "$*" in
    *projectCards*|*projectItems*) echo "deprecated classic projects field queried" >&2; exit 3 ;;
  esac
  echo '{"number":201,"title":"Avoid deprecated projectCards","state":"OPEN","body":"details","url":"https://github.com/owner/repo/issues/201"}'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  if [ "$3" = "999" ]; then
    echo "pr not found" >&2
    exit 1
  fi
  case "$*" in
    *"--json "*) ;;
    *) echo "missing --json flag" >&2; exit 2 ;;
  esac
  case "$*" in
    *projectCards*|*projectItems*) echo "deprecated classic projects field queried" >&2; exit 3 ;;
  esac
  echo '{"number":208,"title":"BG fetch and pull","state":"MERGED","headRefName":"feature/bg","baseRefName":"master"}'
  exit 0
fi
exit 1
`
	teaScript := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + teaLog + `"
case "$*" in
  *"--output json"*) ;;
  *) echo "missing --output json flag" >&2; exit 2 ;;
esac
if [ "$1" = "issues" ] && [ "$2" = "999" ]; then
  echo "gitea issue not found" >&2
  exit 1
fi
if [ "$1" = "pulls" ] && [ "$2" = "999" ]; then
  echo "gitea pull not found" >&2
  exit 1
fi
if [ "$1" = "issues" ] && [ "$2" = "4" ]; then
  echo '{"index":4,"title":"Gitea task","state":"open"}'
  exit 0
fi
if [ "$1" = "pulls" ] && [ "$2" = "9" ]; then
  echo '{"index":9,"title":"Gitea pull","state":"open"}'
  exit 0
fi
exit 1
`
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "tea"), []byte(teaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/owner/repo", "gitea.example.com/org/app"}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(t.TempDir(), 65536, nil)
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	defer mgr.Shutdown()

	ctx := context.Background()

	// GitHub issue_view passes explicit --json fields without projectCards.
	issueRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_view",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 201,
	})
	if err != nil {
		t.Fatalf("gh issue_view failed: %v", err)
	}
	if issueRes.Action != "issue_view" || issueRes.Platform != ForgePlatformGitHub || issueRes.IssueNumber != 201 {
		t.Fatalf("unexpected issue_view result metadata: %+v", issueRes)
	}
	if issueRes.Truncated {
		t.Fatalf("expected non-truncated gh issue_view result, got %+v", issueRes)
	}
	var parsedIssue map[string]any
	if err := json.Unmarshal([]byte(issueRes.CLIOutput), &parsedIssue); err != nil {
		t.Fatalf("expected JSON CLIOutput from gh issue_view, got %q (err=%v)", issueRes.CLIOutput, err)
	}

	// GitHub pr_view passes explicit --json fields without projectCards.
	prRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_view",
		WorkDir:  "github.com/owner/repo",
		PRNumber: 208,
	})
	if err != nil {
		t.Fatalf("gh pr_view failed: %v", err)
	}
	if prRes.Action != "pr_view" || prRes.Platform != ForgePlatformGitHub || prRes.PRNumber != 208 {
		t.Fatalf("unexpected pr_view result metadata: %+v", prRes)
	}
	if prRes.Truncated {
		t.Fatalf("expected non-truncated gh pr_view result, got %+v", prRes)
	}
	var parsedPR map[string]any
	if err := json.Unmarshal([]byte(prRes.CLIOutput), &parsedPR); err != nil {
		t.Fatalf("expected JSON CLIOutput from gh pr_view, got %q (err=%v)", prRes.CLIOutput, err)
	}

	// Verify exact gh argv logged against hardcoded gh 2.23-compatible field lists.
	ghLogBytes, err := os.ReadFile(ghLog)
	if err != nil {
		t.Fatal(err)
	}
	ghCalls := strings.Split(strings.TrimSpace(string(ghLogBytes)), "\n")
	wantIssueCall := "issue view 201 --repo owner/repo --json number,title,body,state,labels,milestone,url,assignees,author,createdAt,updatedAt"
	wantPRCall := "pr view 208 --repo owner/repo --json number,title,body,state,isDraft,url,baseRefName,headRefName,mergeable,mergeStateStatus,reviewDecision,labels,milestone,assignees,author,createdAt,updatedAt,mergedAt"
	if len(ghCalls) != 2 || ghCalls[0] != wantIssueCall || ghCalls[1] != wantPRCall {
		t.Fatalf("unexpected gh argv calls:\ngot:  %q\nwant: [%q, %q]", ghCalls, wantIssueCall, wantPRCall)
	}

	// Gitea issue_view and pr_view pass --output json for platform-native JSON CLIOutput.
	giteaIssueRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_view",
		WorkDir:     "gitea.example.com/org/app",
		IssueNumber: 4,
	})
	if err != nil {
		t.Fatalf("gitea issue_view failed: %v", err)
	}
	if err := json.Unmarshal([]byte(giteaIssueRes.CLIOutput), &parsedIssue); err != nil {
		t.Fatalf("expected JSON CLIOutput from tea issue_view, got %q (err=%v)", giteaIssueRes.CLIOutput, err)
	}
	giteaPRRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_view",
		WorkDir:  "gitea.example.com/org/app",
		PRNumber: 9,
	})
	if err != nil {
		t.Fatalf("gitea pr_view failed: %v", err)
	}
	if err := json.Unmarshal([]byte(giteaPRRes.CLIOutput), &parsedPR); err != nil {
		t.Fatalf("expected JSON CLIOutput from tea pr_view, got %q (err=%v)", giteaPRRes.CLIOutput, err)
	}
	teaLogBytes, err := os.ReadFile(teaLog)
	if err != nil {
		t.Fatal(err)
	}
	teaCalls := strings.Split(strings.TrimSpace(string(teaLogBytes)), "\n")
	if len(teaCalls) != 2 || teaCalls[0] != "issues 4 --repo org/app --output json" || teaCalls[1] != "pulls 9 --repo org/app --output json" {
		t.Fatalf("unexpected tea argv calls: %q", teaCalls)
	}

	// Non-zero exit and invalid numbers propagate errors cleanly across both GitHub and Gitea.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_view", WorkDir: "github.com/owner/repo", IssueNumber: 0}); err == nil {
		t.Fatal("expected error for non-positive issue_number")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "pr_view", WorkDir: "github.com/owner/repo", PRNumber: 0}); err == nil {
		t.Fatal("expected error for non-positive pr_number")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_view", WorkDir: "github.com/owner/repo", IssueNumber: 999}); err == nil || !strings.Contains(err.Error(), "gh issue_view #999 failed (exit 1)") {
		t.Fatalf("expected gh issue_view exit error, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "pr_view", WorkDir: "github.com/owner/repo", PRNumber: 999}); err == nil || !strings.Contains(err.Error(), "gh pr_view #999 failed (exit 1)") {
		t.Fatalf("expected gh pr_view exit error, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_view", WorkDir: "gitea.example.com/org/app", IssueNumber: 999}); err == nil || !strings.Contains(err.Error(), "tea issue_view #999 failed (exit 1)") {
		t.Fatalf("expected tea issue_view exit error, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "pr_view", WorkDir: "gitea.example.com/org/app", PRNumber: 999}); err == nil || !strings.Contains(err.Error(), "tea pr_view #999 failed (exit 1)") {
		t.Fatalf("expected tea pr_view exit error, got: %v", err)
	}

	// Oversized JSON payloads exceeding maxInlineBytes must surface Truncated and LogPath
	// so callers never silently mistake truncated output for valid JSON.
	smallOutProc := security.NewOutputProcessor(t.TempDir(), 64, nil)
	smallMgr := NewManager(guard, router, smallOutProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	defer smallMgr.Shutdown()

	truncIssueRes, err := smallMgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_view",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 201,
	})
	if err != nil {
		t.Fatalf("truncated gh issue_view failed unexpectedly: %v", err)
	}
	if !truncIssueRes.Truncated || truncIssueRes.LogPath == "" {
		t.Fatalf("expected Truncated=true and non-empty LogPath for oversized issue_view, got %+v", truncIssueRes)
	}
	fullIssueBytes, err := os.ReadFile(truncIssueRes.LogPath)
	if err != nil {
		t.Fatalf("failed reading full issue_view log at %s: %v", truncIssueRes.LogPath, err)
	}
	if err := json.Unmarshal(fullIssueBytes, &parsedIssue); err != nil {
		t.Fatalf("expected full issue_view log to contain valid JSON, got %q (err=%v)", string(fullIssueBytes), err)
	}

	truncPRRes, err := smallMgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_view",
		WorkDir:  "github.com/owner/repo",
		PRNumber: 208,
	})
	if err != nil {
		t.Fatalf("truncated gh pr_view failed unexpectedly: %v", err)
	}
	if !truncPRRes.Truncated || truncPRRes.LogPath == "" {
		t.Fatalf("expected Truncated=true and non-empty LogPath for oversized pr_view, got %+v", truncPRRes)
	}
	fullPRBytes, err := os.ReadFile(truncPRRes.LogPath)
	if err != nil {
		t.Fatalf("failed reading full pr_view log at %s: %v", truncPRRes.LogPath, err)
	}
	if err := json.Unmarshal(fullPRBytes, &parsedPR); err != nil {
		t.Fatalf("expected full pr_view log to contain valid JSON, got %q (err=%v)", string(fullPRBytes), err)
	}
}
