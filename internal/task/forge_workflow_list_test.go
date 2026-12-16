package task

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestParseForgeMilestonesJSON(t *testing.T) {
	ghJSON := `[
		{"number":2,"title":"v0.6.0","state":"open","due_on":"2026-12-31T23:59:59Z","open_issues":4,"closed_issues":1,"description":"Next minor"}
	]`
	ghItems, err := parseForgeMilestonesJSON(ghJSON)
	if err != nil {
		t.Fatalf("parse gh milestones failed: %v", err)
	}
	wantGH := []ForgeMilestoneItem{{
		Number:       2,
		Title:        "v0.6.0",
		State:        "open",
		DueOn:        "2026-12-31T23:59:59Z",
		OpenIssues:   4,
		ClosedIssues: 1,
		Description:  "Next minor",
	}}
	if !reflect.DeepEqual(ghItems, wantGH) {
		t.Fatalf("gh milestones = %+v, want %+v", ghItems, wantGH)
	}

	teaJSON := `[
		{"id":"7","title":"Demo Dec 2026","state":"OPEN","duedate":"2026-12-20","items_open":"3","items_closed":"5","description":"Playable demo"}
	]`
	teaItems, err := parseForgeMilestonesJSON(teaJSON)
	if err != nil {
		t.Fatalf("parse tea milestones failed: %v", err)
	}
	wantTea := []ForgeMilestoneItem{{
		Number:       7,
		Title:        "Demo Dec 2026",
		State:        "open",
		DueOn:        "2026-12-20",
		OpenIssues:   3,
		ClosedIssues: 5,
		Description:  "Playable demo",
	}}
	if !reflect.DeepEqual(teaItems, wantTea) {
		t.Fatalf("tea milestones = %+v, want %+v", teaItems, wantTea)
	}

	emptyItems, err := parseForgeMilestonesJSON("null")
	if err != nil || len(emptyItems) != 0 {
		t.Fatalf("expected empty slice for null, got %+v (err=%v)", emptyItems, err)
	}

	noisyJSON := "Warning: gh token scope check skipped\n[{\"number\":9,\"title\":\"v0.9\",\"state\":\"open\"}]\ntrailing notice"
	noisyItems, err := parseForgeMilestonesJSON(noisyJSON)
	if err != nil || len(noisyItems) != 1 || noisyItems[0].Number != 9 || noisyItems[0].Title != "v0.9" {
		t.Fatalf("expected noisy JSON to parse cleanly, got %+v (err=%v)", noisyItems, err)
	}

	if _, err := parseForgeMilestonesJSON("not-json-at-all"); err == nil {
		t.Fatal("expected malformed milestone JSON to fail")
	}
}

func TestParseForgeIssuesJSON(t *testing.T) {
	ghJSON := `[
		{"number":156,"title":"feat: list actions","state":"OPEN","milestone":{"title":"v0.5.2"},"labels":[{"name":"enhancement"},{"name":"workflow"}],"url":"https://github.com/o/r/issues/156"}
	]`
	ghItems, err := parseForgeIssuesJSON(ghJSON)
	if err != nil {
		t.Fatalf("parse gh issues failed: %v", err)
	}
	wantGH := []ForgeIssueItem{{
		Number:    156,
		Title:     "feat: list actions",
		State:     "open",
		Milestone: "v0.5.2",
		Labels:    []string{"enhancement", "workflow"},
		URL:       "https://github.com/o/r/issues/156",
	}}
	if !reflect.DeepEqual(ghItems, wantGH) {
		t.Fatalf("gh issues = %+v, want %+v", ghItems, wantGH)
	}

	teaJSON := `[
		{"index":"#12","title":"UI polish","state":"CLOSED","milestone":"Demo","labels":"ui, bug","url":"https://git.example.com/o/r/issues/12"}
	]`
	teaItems, err := parseForgeIssuesJSON(teaJSON)
	if err != nil {
		t.Fatalf("parse tea issues failed: %v", err)
	}
	wantTea := []ForgeIssueItem{{
		Number:    12,
		Title:     "UI polish",
		State:     "closed",
		Milestone: "Demo",
		Labels:    []string{"ui", "bug"},
		URL:       "https://git.example.com/o/r/issues/12",
	}}
	if !reflect.DeepEqual(teaItems, wantTea) {
		t.Fatalf("tea issues = %+v, want %+v", teaItems, wantTea)
	}

	noisyJSON := "notice: deprecation warning\n[{\"number\":42,\"title\":\"Noisy\",\"state\":\"open\"}]\n"
	noisyItems, err := parseForgeIssuesJSON(noisyJSON)
	if err != nil || len(noisyItems) != 1 || noisyItems[0].Number != 42 {
		t.Fatalf("expected noisy issue JSON to parse cleanly, got %+v (err=%v)", noisyItems, err)
	}

	if _, err := parseForgeIssuesJSON("{broken"); err == nil {
		t.Fatal("expected malformed issue JSON to fail")
	}
}

func TestForgeWorkflowListActionsEndToEnd(t *testing.T) {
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
if [ "$1" = "api" ]; then
  case "$*" in
    *state=closed*) echo '[]'; exit 0 ;;
  esac
  echo '[{"number":1,"title":"v1.0","state":"open","open_issues":2,"closed_issues":3}]'
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "list" ]; then
  case "$*" in
    *trigger-fail*) echo 'simulated gh failure' >&2; exit 2 ;;
    *--state\ closed*) echo '[]'; exit 0 ;;
  esac
  if [ "${FORCE_WARN:-0}" = "1" ]; then
    echo 'warning: minor stderr note' >&2
  fi
  echo '[{"number":10,"title":"Bug A","state":"OPEN","milestone":{"title":"v1.0"},"labels":[{"name":"bug"}],"url":"https://github.com/owner/repo/issues/10"}]'
  exit 0
fi
exit 1
`
	teaScript := `#!/bin/sh
set -eu
printf '%s\n' "$*" >> "` + teaLog + `"
if [ "$1" = "milestones" ] && [ "$2" = "list" ]; then
  echo '[{"id":3,"title":"Sprint 1","state":"open","items_open":1,"items_closed":0}]'
  exit 0
fi
if [ "$1" = "issues" ] && [ "$2" = "list" ]; then
  echo '[{"index":4,"title":"Task B","state":"open","milestone":"Sprint 1","labels":["dev"],"url":"https://gitea.example.com/org/app/issues/4"}]'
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

	guard, err := security.NewPathGuard(wsRoot, []string{"github.com/owner/repo", "gitea.example.com/org/app"})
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

	ctx := context.Background()

	// GitHub list_milestones (limit clamped to 100)
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_milestones",
		WorkDir: "github.com/owner/repo",
		State:   "all",
		Limit:   500,
	})
	if err != nil {
		t.Fatalf("gh list_milestones failed: %v", err)
	}
	if res.Milestones == nil || len(*res.Milestones) != 1 || (*res.Milestones)[0].Title != "v1.0" || (*res.Milestones)[0].OpenIssues != 2 {
		t.Fatalf("unexpected gh milestones: %+v", res.Milestones)
	}

	// Empty list_milestones must still serialize "milestones":[] in JSON
	emptyMS, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_milestones",
		WorkDir: "github.com/owner/repo",
		State:   "closed",
	})
	if err != nil {
		t.Fatalf("gh empty list_milestones failed: %v", err)
	}
	emptyMSJSON, err := json.Marshal(emptyMS)
	if err != nil || !strings.Contains(string(emptyMSJSON), `"milestones":[]`) {
		t.Fatalf("expected empty milestones JSON field, got %s (err=%v)", string(emptyMSJSON), err)
	}

	// GitHub list_issues with milestone + labels filter
	t.Setenv("FORCE_WARN", "1")
	res, err = mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:    "list_issues",
		WorkDir:   "github.com/owner/repo",
		Milestone: "v1.0",
		Labels:    []string{"bug"},
	})
	if err != nil {
		t.Fatalf("gh list_issues failed: %v", err)
	}
	if res.Issues == nil || len(*res.Issues) != 1 || (*res.Issues)[0].Number != 10 || (*res.Issues)[0].Milestone != "v1.0" {
		t.Fatalf("unexpected gh issues: %+v", res.Issues)
	}

	// Empty list_issues must still serialize "issues":[] in JSON
	emptyIssues, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: "github.com/owner/repo",
		State:   "closed",
	})
	if err != nil {
		t.Fatalf("gh empty list_issues failed: %v", err)
	}
	emptyIssuesJSON, err := json.Marshal(emptyIssues)
	if err != nil || !strings.Contains(string(emptyIssuesJSON), `"issues":[]`) {
		t.Fatalf("expected empty issues JSON field, got %s (err=%v)", string(emptyIssuesJSON), err)
	}
	t.Setenv("FORCE_WARN", "0")

	// Gitea list_milestones + list_issues
	res, err = mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_milestones",
		WorkDir: "gitea.example.com/org/app",
	})
	if err != nil {
		t.Fatalf("tea list_milestones failed: %v", err)
	}
	if res.Milestones == nil || len(*res.Milestones) != 1 || (*res.Milestones)[0].Number != 3 || (*res.Milestones)[0].Title != "Sprint 1" {
		t.Fatalf("unexpected tea milestones: %+v", res.Milestones)
	}

	res, err = mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:    "list_issues",
		WorkDir:   "gitea.example.com/org/app",
		Milestone: "Sprint 1",
		Labels:    []string{"dev"},
		Limit:     10,
	})
	if err != nil {
		t.Fatalf("tea list_issues failed: %v", err)
	}
	if res.Issues == nil || len(*res.Issues) != 1 || (*res.Issues)[0].Number != 4 || (*res.Issues)[0].Title != "Task B" {
		t.Fatalf("unexpected tea issues: %+v", res.Issues)
	}

	// Validation rejections
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_milestones", WorkDir: "github.com/owner/repo", State: "invalid"}); err == nil {
		t.Fatal("expected invalid state to be rejected")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: "github.com/owner/repo", Limit: -1}); err == nil {
		t.Fatal("expected negative limit to be rejected")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: "github.com/owner/repo", Milestone: "--inject"}); err == nil {
		t.Fatal("expected leading '-' milestone to be rejected")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: "github.com/owner/repo", Labels: []string{"--bad"}}); err == nil {
		t.Fatal("expected leading '-' label to be rejected")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: "github.com/owner/repo", Milestone: "trigger-fail"}); err == nil {
		t.Fatal("expected non-zero gh exit to return error")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: "gitea.example.com/org/app", Labels: []string{"bug,p1"}}); err == nil || !strings.Contains(err.Error(), "commas") {
		t.Fatalf("expected gitea label with comma to be rejected, got: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: "gitea.example.com/org/app", Milestone: "v1.0,v2.0"}); err == nil || !strings.Contains(err.Error(), "commas") {
		t.Fatalf("expected gitea milestone with comma to be rejected, got: %v", err)
	}

	ghLogged, _ := os.ReadFile(ghLog)
	ghArgs := string(ghLogged)
	if !strings.Contains(ghArgs, "per_page=100") {
		t.Fatalf("expected limit clamped to 100 in gh args, got: %s", ghArgs)
	}
	if !strings.Contains(ghArgs, "issue list --repo owner/repo --state open --limit 30") {
		t.Fatalf("expected gh issue list to pass explicit --repo owner/repo, got: %s", ghArgs)
	}
	teaLogged, _ := os.ReadFile(teaLog)
	teaArgs := string(teaLogged)
	if !strings.Contains(teaArgs, "milestones list --state open --limit 30 --fields id,title,state,items_open,items_closed,duedate,description --output json") ||
		!strings.Contains(teaArgs, "issues list --state open --kind issues --limit 10 --fields index,title,state,milestone,labels,url --output json --milestones Sprint 1 --labels dev") {
		t.Fatalf("unexpected tea args: %s", teaArgs)
	}
}

func TestUnmarshalForgeJSONArrayEdgeCases(t *testing.T) {
	// Bracketed stderr warning lines before and after a valid JSON array must be tolerated.
	withBracketedWarnings := "[warn] deprecated flag\n[{\"number\": 7, \"title\": \"ok\"}]\n[notice] done\n"
	rows, err := unmarshalForgeJSONArray(withBracketedWarnings)
	if err != nil {
		t.Fatalf("expected bracketed warnings around JSON array to parse, got err: %v", err)
	}
	if len(rows) != 1 || rows[0]["title"] != "ok" {
		t.Fatalf("unexpected rows: %+v", rows)
	}

	// A pure JSON object containing a nested array must be rejected, not misparsed as rows.
	errObj := `{"message":"validation failed","errors":[{"resource":"Issue","code":"invalid"}]}`
	if rows, err := unmarshalForgeJSONArray(errObj); err == nil {
		t.Fatalf("expected JSON object with nested array to fail, got rows=%+v", rows)
	}

	// A warning line followed by a JSON object containing a nested array must also be rejected.
	warnThenObj := "[warn] rate limit near\n{\n  \"message\": \"failed\",\n  \"errors\":\n  [\n    {\"code\": 1}\n  ]\n}\n"
	if rows, err := unmarshalForgeJSONArray(warnThenObj); err == nil {
		t.Fatalf("expected warning + JSON object with nested array to fail, got rows=%+v", rows)
	}

	// Trailing garbage on the same line as a JSON array must be rejected.
	if rows, err := unmarshalForgeJSONArray(`[]garbage`); err == nil {
		t.Fatalf("expected []garbage to fail, got rows=%+v", rows)
	}
	if rows, err := unmarshalForgeJSONArray(`[{"number":1}]garbage`); err == nil {
		t.Fatalf("expected array with same-line trailing garbage to fail, got rows=%+v", rows)
	}

	// parseForgeIssueBody must tolerate stderr warnings and preserve intentionally empty bodies.
	noisyBody, err := parseForgeIssueBody("[warn] deprecated\n{\"body\":\"hello world\"}\n[notice] done\n")
	if err != nil || noisyBody != "hello world" {
		t.Fatalf("expected noisy JSON issue body to parse, got %q (err=%v)", noisyBody, err)
	}
	indentedBody, err := parseForgeIssueBody("[warn] deprecated\n  {\"body\":\"indented world\"}\n")
	if err != nil || indentedBody != "indented world" {
		t.Fatalf("expected indented JSON issue body after warning to parse, got %q (err=%v)", indentedBody, err)
	}
	emptyBody, err := parseForgeIssueBody(`{"body":""}`)
	if err != nil || emptyBody != "" {
		t.Fatalf("expected empty JSON issue body to return empty string, got %q (err=%v)", emptyBody, err)
	}
	descBody, err := parseForgeIssueBody(`{"description":"gitea body"}`)
	if err != nil || descBody != "gitea body" {
		t.Fatalf("expected gitea description to parse, got %q (err=%v)", descBody, err)
	}
	if _, err := parseForgeIssueBody("not json at all"); err == nil {
		t.Fatal("expected non-JSON issue body output to return error")
	}
	if _, err := parseForgeIssueBody(`{}`); err == nil {
		t.Fatal("expected empty JSON object without body/description to return error")
	}
	if _, err := parseForgeIssueBody(`{"message":"Not Found"}`); err == nil {
		t.Fatal("expected error JSON object without body/description to return error")
	}
	if _, err := parseForgeIssueBody(`null`); err == nil {
		t.Fatal("expected JSON null to return error")
	}
	// Pretty-printed error object containing a nested "body" key must not be misparsed as an issue body.
	nestedErrObj := "{\n  \"message\": \"Not Found\",\n  \"details\":\n  {\n    \"body\": \"oops\"\n  }\n}"
	if body, err := parseForgeIssueBody(nestedErrObj); err == nil {
		t.Fatalf("expected pretty-printed error object with nested body to fail, got %q", body)
	}
	noisyNestedErrObj := "[warn] api error\n" + nestedErrObj + "\n"
	if body, err := parseForgeIssueBody(noisyNestedErrObj); err == nil {
		t.Fatalf("expected noisy error object with nested body to fail, got %q", body)
	}
	if body, err := parseForgeIssueBody(`[{"body":"from array"}]`); err == nil {
		t.Fatalf("expected top-level JSON array to fail, got %q", body)
	}
}

func TestForgeWorkflowTruncatedOutputHandling(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "owner", "bigrepo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Build a JSON array of 10 issues and an oversized issue body that exceed a small 512-byte inline limit.
	var issues []map[string]any
	for i := 1; i <= 10; i++ {
		issues = append(issues, map[string]any{
			"number": i,
			"title":  "Long issue title padding " + strings.Repeat("x", 80),
			"state":  "OPEN",
			"url":    "https://github.com/owner/bigrepo/issues/1",
		})
	}
	bigListJSON, err := json.Marshal(issues)
	if err != nil {
		t.Fatal(err)
	}
	bigBody := "## Background\n" + strings.Repeat("Long context line.\n", 60) + "\n## Checkpoints\n- [ ] `[test]` unit tests\n"
	bigIssueJSON, err := json.Marshal(map[string]string{"body": bigBody})
	if err != nil {
		t.Fatal(err)
	}

	binDir := t.TempDir()
	editCalledFile := filepath.Join(t.TempDir(), "edit_called")
	listFile := filepath.Join(t.TempDir(), "list.json")
	issueFile := filepath.Join(t.TempDir(), "issue.json")
	if err := os.WriteFile(listFile, bigListJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(issueFile, bigIssueJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	ghStub := `#!/bin/sh
if [ "$1" = "issue" ] && [ "$2" = "list" ]; then
  cat "` + listFile + `"
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "view" ]; then
  cat "` + issueFile + `"
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "edit" ]; then
  echo "edited" > "` + editCalledFile + `"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghStub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")

	// Case 1: With logDir configured, truncated inline output recovers full JSON from LogPath.
	withLogProc := security.NewOutputProcessor(t.TempDir(), 512, nil)
	mgrWithLog := NewManager(guard, router, withLogProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	listRes, err := mgrWithLog.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: "github.com/owner/bigrepo",
	})
	if err != nil {
		t.Fatalf("expected truncated list_issues to recover via LogPath, got err: %v", err)
	}
	if listRes.Issues == nil || len(*listRes.Issues) != 10 {
		t.Fatalf("expected 10 recovered issues, got %+v", listRes.Issues)
	}
	if _, err := mgrWithLog.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:      "verify_gate",
		WorkDir:     "github.com/owner/bigrepo",
		IssueNumber: 1,
	}); err != nil {
		t.Fatalf("expected truncated verify_gate to recover full issue body via LogPath, got err: %v", err)
	}

	// Case 2: Without logDir (no persisted full log), truncated output must fail cleanly
	// and check_item must NOT edit/corrupt the issue body.
	noLogProc := security.NewOutputProcessor("", 512, nil)
	mgrNoLog := NewManager(guard, router, noLogProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	if _, err := mgrNoLog.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: "github.com/owner/bigrepo",
	}); err == nil || !strings.Contains(err.Error(), "max_inline_output_bytes") {
		t.Fatalf("expected actionable truncation error for list_issues without logDir, got: %v", err)
	}
	if _, err := mgrNoLog.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:         "check_item",
		WorkDir:        "github.com/owner/bigrepo",
		IssueNumber:    1,
		ItemIndex:      1,
		EvidenceSource: EvidenceSourceExternal,
		Note:           "ran outside",
	}); err == nil || !strings.Contains(err.Error(), "max_inline_output_bytes") {
		t.Fatalf("expected actionable truncation error for check_item without logDir, got: %v", err)
	}
	if _, statErr := os.Stat(editCalledFile); statErr == nil {
		t.Fatal("check_item must NOT invoke gh issue edit when fetched issue body was truncated")
	}
}
