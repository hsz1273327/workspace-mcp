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

	"github.com/hsz1273327/workspace-mcp/internal/config"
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
	if !strings.Contains(teaArgs, "milestones list --repo org/app --state open --limit 30 --fields id,title,state,items_open,items_closed,duedate,description --output json") ||
		!strings.Contains(teaArgs, "issues list --repo org/app --state open --kind issues --limit 10 --fields index,title,state,milestone,labels,url --output json --milestones Sprint 1 --labels dev") {
		t.Fatalf("unexpected tea args: %s", teaArgs)
	}
}

func TestForgeWorkflowListTruncatedParseIncludesLogID(t *testing.T) {
	wsRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsRoot, "github.com", "owner", "repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	// Emit valid prefix of JSON array exceeding 64-byte cap so output truncates and fails JSON parse.
	ghScript := "#!/bin/sh\n" +
		"printf '[{\"title\":\"'\n" +
		"head -c 256 /dev/zero | tr '\\0' 'x'\n" +
		"printf '\"}]\\n'\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/owner/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 64, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	defer mgr.Shutdown()

	for _, action := range []string{"list_milestones", "list_issues"} {
		_, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
			Action:  action,
			WorkDir: "github.com/owner/repo",
		})
		if err == nil {
			t.Fatalf("%s: expected truncated JSON parse error", action)
		}
		if !strings.Contains(err.Error(), "output truncated; log_id=") {
			t.Fatalf("%s: expected error to include log_id, got %v", action, err)
		}
	}
}
