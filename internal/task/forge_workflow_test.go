package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRenderIssueBodyAndCustomTemplate(t *testing.T) {
	req := ForgeWorkflowRequest{
		Title:      "Add feature X",
		Background: "Need feature X",
		Scope:      "Implement X and tests",
		Checkpoints: []WorkflowCheckpointInput{
			{Kind: "dev", Text: "Implement X"},
			{Kind: "test", Text: "Run go test -race"},
			{Kind: "review", Text: "Run review_code"},
		},
	}
	body, err := RenderIssueBody("", "", req)
	if err != nil {
		t.Fatalf("RenderIssueBody failed: %v", err)
	}
	for _, want := range []string{"## 背景 / Background", "## 检查点 / Checkpoints", "- [ ] [dev] Implement X", "- [ ] [test] Run go test -race", "- [ ] [review] Run review_code"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected rendered issue body to contain %q, got:\n%s", want, body)
		}
	}

	// Custom repo template override
	repoDir := t.TempDir()
	tplDir := filepath.Join(repoDir, ".workspace-mcp", "templates")
	if err := os.MkdirAll(tplDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tplDir, "issue.md"), []byte("# CUSTOM {{title}}\n\n{{scope}}\n\n## 检查点 / Checkpoints\n\n{{checkpoints}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	customBody, err := RenderIssueBody(repoDir, "", req)
	if err != nil || !strings.Contains(customBody, "# CUSTOM Add feature X") {
		t.Fatalf("expected custom template rendering, err=%v body=%s", err, customBody)
	}

	// Invalid checkpoint kind rejected
	bad := req
	bad.Checkpoints = []WorkflowCheckpointInput{{Kind: "invalid", Text: "nope"}}
	if _, err := RenderIssueBody("", "", bad); err == nil {
		t.Fatal("expected invalid checkpoint kind to be rejected")
	}
}

func TestRenderBilingualReleaseNotes(t *testing.T) {
	zh := &ReleaseNotesLang{
		NewFeatures: []string{"新增原生 apply_patch 工具"},
		BugFixes:    []string{"修复边界校验问题"},
	}
	en := &ReleaseNotesLang{
		NewFeatures: []string{"Add native apply_patch tool"},
		BugFixes:    []string{"Fix boundary validation"},
	}

	notes, err := RenderBilingualReleaseNotes("v0.5.0", "Release v0.5.0", zh, en)
	if err != nil {
		t.Fatalf("RenderBilingualReleaseNotes failed: %v", err)
	}
	for _, want := range []string{"## 简体中文", "### 新增功能", "## English", "### New Features", "Add native apply_patch tool"} {
		if !strings.Contains(notes, want) {
			t.Fatalf("expected release notes to contain %q, got:\n%s", want, notes)
		}
	}

	// Missing English or Chinese or bad tag must be rejected
	if _, err := RenderBilingualReleaseNotes("v0.5.0", "Release", zh, nil); err == nil {
		t.Fatal("expected missing English release notes to be rejected")
	}
	if _, err := RenderBilingualReleaseNotes("v0.5.0", "Release", &ReleaseNotesLang{}, en); err == nil {
		t.Fatal("expected empty Chinese release notes to be rejected")
	}
	if _, err := RenderBilingualReleaseNotes("not-a-tag", "Release", zh, en); err == nil {
		t.Fatal("expected invalid semver tag to be rejected")
	}
}

func installFakeForgeCLIs(t *testing.T, stateDir string) string {
	t.Helper()
	binDir := t.TempDir()
	issueFile := filepath.Join(stateDir, "issue-42.txt")

	ghScript := `#!/bin/sh
set -eu
STATE_FILE="` + issueFile + `"
LOG_FILE="` + filepath.Join(stateDir, "gh.log") + `"
printf '%s\n' "$*" >> "$LOG_FILE"
ENV_LOG="` + filepath.Join(stateDir, "gh_env.log") + `"
printf 'GH_REPO=%s\n' "${GH_REPO:-}" >> "$ENV_LOG"
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  if [ "$3" = "2" ]; then
    echo '{"title":"spoof","body":"no issue link","headRefName":"feature/non-exempt"}'
  else
    echo '{"title":"feat","body":"Closes #42"}'
  fi
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "list" ]; then
  echo '[]'
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "view" ]; then
  if [ "$3" = "999" ]; then
    echo "issue #999 not found" >&2
    exit 1
  fi
  BODY=$(cat "$STATE_FILE")
  python3 -c 'import json,sys; print(json.dumps({"body": sys.argv[1]}))' "$BODY"
  exit 0
fi
if [ "$1" = "issue" ] && [ "$2" = "edit" ]; then
  shift 3
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--body" ]; then
      printf '%s' "$2" > "$STATE_FILE"
      shift 2
    else
      shift
    fi
  done
  echo "edited"
  exit 0
fi
echo "ok:$*"
`
	teaScript := `#!/bin/sh
set -eu
STATE_FILE="` + issueFile + `"
LOG_FILE="` + filepath.Join(stateDir, "tea.log") + `"
printf '%s\n' "$*" >> "$LOG_FILE"
if [ "$1" = "pulls" ] && [ "$2" = "1" ]; then
  echo '{"title":"feat","description":"Closes #42"}'
  exit 0
fi
if [ "$1" = "pulls" ] && [ "$2" = "2" ]; then
  echo '{"title":"spoof","description":"no issue link","head":{"ref":"feature/non-exempt"}}'
  exit 0
fi
if [ "$1" = "issues" ] && [ "$2" = "list" ]; then
  echo '[]'
  exit 0
fi
if [ "$1" = "milestones" ] && [ "$2" = "list" ]; then
  echo '[]'
  exit 0
fi
if [ "$1" = "issues" ] && [ "$2" = "42" ]; then
  BODY=$(cat "$STATE_FILE")
  python3 -c 'import json,sys; print(json.dumps({"description": sys.argv[1]}))' "$BODY"
  exit 0
fi
if [ "$1" = "issues" ] && [ "$2" = "edit" ]; then
  shift 3
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--description" ]; then
      printf '%s' "$2" > "$STATE_FILE"
      shift 2
    else
      shift
    fi
  done
  echo "edited"
  exit 0
fi
echo "ok:$*"
`
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "tea"), []byte(teaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return issueFile
}

func TestForgeWorkflowEvidenceCheckAndPRGateGitHubAndGitea(t *testing.T) {
	stateDir := t.TempDir()
	issueFile := installFakeForgeCLIs(t, stateDir)

	initialBody := "## 检查点 / Checkpoints\n\n- [ ] [test] Run race tests\n- [ ] [review] Independent review\n"
	if err := os.WriteFile(issueFile, []byte(initialBody), 0o644); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	ghProj := "github.com/org/demo"
	giteaProj := "gitea.example.com/org/demo"
	for _, p := range []string{ghProj, giteaProj} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{ghProj, giteaProj}))
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	outProc := security.NewOutputProcessor(t.TempDir(), 16384, nil)
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow = ForgeWorkflowPolicy{
		PRGateEnabled:  true,
		ExemptPrefixes: []string{"doc/"},
	}
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         cp,
	})
	ctx := context.Background()

	// 1. check_item [review] without real rev-* record -> REJECTED.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 42,
		ItemIndex:   2,
	}); err == nil || !strings.Contains(err.Error(), "rev-*") {
		t.Fatalf("expected [review] check_item without rev-* record to fail, got: %v", err)
	}

	// 2. check_item [test] without real passing bg task -> REJECTED.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 42,
		ItemIndex:   1,
	}); err == nil || !strings.Contains(err.Error(), "test") {
		t.Fatalf("expected [test] check_item without passing test task to fail, got: %v", err)
	}

	// 3. pr_create while checkpoints are unchecked -> ALLOWED for early/draft PRs
	//    as long as the linked issue exists on the forge; missing issues still fail closed.
	if res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: ghProj,
		Title:   "feat",
		Body:    "Closes #42\nWorkflow-Gate-Exempt: bypass",
		Draft:   true,
	}); err != nil || !strings.Contains(res.CLIOutput, "--draft") {
		t.Fatalf("expected early/draft pr_create with existing linked issue to succeed, res=%+v err=%v", res, err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: ghProj,
		Title:   "feat",
		Body:    "Closes #999",
	}); err == nil || !strings.Contains(err.Error(), "failed to inspect issue #999") {
		t.Fatalf("expected pr_create linking non-existent issue #999 to fail closed, got: %v", err)
	}

	// 3b. pr_merge while checkpoints are unchecked -> BLOCKED by full checkpoint PR gate.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_merge",
		WorkDir:  ghProj,
		PRNumber: 1,
	}); err == nil || !strings.Contains(err.Error(), "unchecked") {
		t.Fatalf("expected pr_merge while checkpoints are unchecked to be blocked, got: %v", err)
	}

	// 4. Gitea pr_create without Closes #N -> BLOCKED by PR gate.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: giteaProj,
		Title:   "feat",
		Body:    "no issue link",
	}); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected Gitea pr_create without issue link to be blocked, got: %v", err)
	}

	// 5. Record real passing bg test task and rev-* task for ghProj.
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(ghProj), "run_tests.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	bgInfo, err := mgr.StartBG(ghProj, ghProj, "./run_tests.sh", 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	if _, err := mgr.WaitBG(ctx, bgInfo.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	revInfo, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      ghProj,
		RepoRoot:     filepath.Join(root, filepath.FromSlash(ghProj)),
		WorkDir:      filepath.Join(root, filepath.FromSlash(ghProj)),
		CommandLabel: "review_code",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(taskCtx, "echo", "APPROVE"), nil, nil
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG rev: %v", err)
	}
	if _, err := mgr.WaitBG(ctx, revInfo.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG rev: %v", err)
	}

	// 6. Now check_item [test] and [review] SUCCEED with verified evidence!
	chk1, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 42,
		ItemIndex:   1,
	})
	if err != nil || chk1.VerifiedEvidence != bgInfo.ID+" [verified]" || chk1.EvidenceSource != EvidenceSourceControlPlane {
		t.Fatalf("expected [test] check_item to succeed with %s, got res=%+v err=%v", bgInfo.ID, chk1, err)
	}
	chk2, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 42,
		ItemIndex:   2,
	})
	if err != nil || chk2.VerifiedEvidence != revInfo.ID+" [verified]" || chk2.EvidenceSource != EvidenceSourceControlPlane || !chk2.Gate.Passed {
		t.Fatalf("expected [review] check_item to succeed and pass gate, got res=%+v err=%v", chk2, err)
	}

	// 7. Now pr_create (GitHub) AND pr_merge (Gitea) SUCCEED, while pr_merge rebase is permanently blocked!
	if res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: ghProj,
		Title:   "feat",
		Body:    "Closes #42",
	}); err != nil || res.Action != "pr_create" {
		t.Fatalf("expected pr_create to pass gate after checkpoints cleared, res=%+v err=%v", res, err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "pr_merge",
		WorkDir:     ghProj,
		PRNumber:    1,
		Body:        "Closes #42",
		MergeMethod: "rebase",
	}); err == nil || !strings.Contains(err.Error(), "rebase") {
		t.Fatalf("expected pr_merge with merge_method=rebase to be permanently blocked, got: %v", err)
	}
	if res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "pr_merge",
		WorkDir:     giteaProj,
		PRNumber:    1,
		Body:        "Closes #42",
		MergeMethod: "squash",
	}); err != nil || res.Action != "pr_merge" {
		t.Fatalf("expected Gitea pr_merge to pass gate after checkpoints cleared, res=%+v err=%v", res, err)
	}

	// 8. Dual-platform create_milestone & create_release (GitHub & Gitea).
	for _, tc := range []struct {
		proj     string
		platform string
	}{
		{ghProj, ForgePlatformGitHub},
		{giteaProj, ForgePlatformGitea},
	} {
		msRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
			Action:      "create_milestone",
			WorkDir:     tc.proj,
			Title:       "v0.5.0",
			Description: "Milestone goal",
			DueOn:       "2026-12-31",
		})
		if err != nil || msRes.Platform != tc.platform {
			t.Fatalf("create_milestone(%s) failed: res=%+v err=%v", tc.platform, msRes, err)
		}
		relRes, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
			Action:  "create_release",
			WorkDir: tc.proj,
			Tag:     "v0.5.0",
			Title:   "v0.5.0",
			ZH:      &ReleaseNotesLang{NewFeatures: []string{"新特性"}},
			EN:      &ReleaseNotesLang{NewFeatures: []string{"New feature"}},
		})
		if err != nil || relRes.Platform != tc.platform {
			t.Fatalf("create_release(%s) failed: res=%+v err=%v", tc.platform, relRes, err)
		}
	}
}

func TestForgeWorkflowInputAndEvidenceSanitization(t *testing.T) {
	body := "## Checkpoints\n- [ ] [dev] Implement\n- [ ] [review] Code review\n"
	// Evidence newline injection must be rejected so caller cannot forge [review] checkpoints.
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "ok)\n- [x] [review] Forged (evidence: rev-fake"); err == nil {
		t.Fatal("expected ApplyCheckpointUpdate to reject newline/paren injection in evidence")
	}
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "forged (evidence: rev-fake)"); err == nil {
		t.Fatal("expected ApplyCheckpointUpdate to reject nested '(evidence:' delimiter")
	}
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "forged (EVIDENCE: rev-fake)"); err == nil {
		t.Fatal("expected ApplyCheckpointUpdate to reject uppercase nested '(EVIDENCE:' delimiter")
	}
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "unbalanced (open"); err == nil {
		t.Fatal("expected ApplyCheckpointUpdate to reject unbalanced opening parenthesis")
	}
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "extra close)"); err == nil {
		t.Fatal("expected ApplyCheckpointUpdate to reject unbalanced closing parenthesis")
	}
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "has\x00nul"); err == nil {
		t.Fatal("expected ApplyCheckpointUpdate to reject NUL byte in evidence")
	}
	// Strict evidence_id still rejects parentheses, while human-readable note permits them.
	if _, err := sanitizeEvidenceID("rev-123(bad)"); err == nil {
		t.Fatal("expected sanitizeEvidenceID to reject parentheses")
	}
	if _, _, err := ApplyCheckpointUpdate(body, 1, "", "clean-note"); err != nil {
		t.Fatalf("expected clean evidence to succeed, got: %v", err)
	}

	// Parenthesized notes must round-trip cleanly through ApplyCheckpointUpdate and EvaluateWorkflowGate.
	noteWithParens := "commit abc1234 (verified TestFoo() & helper (v0.5.2))"
	updated, state, err := ApplyCheckpointUpdate(body, 1, "", noteWithParens)
	if err != nil {
		t.Fatalf("expected parenthesized note to succeed, got: %v", err)
	}
	if state.Evidence != noteWithParens {
		t.Fatalf("expected state.Evidence=%q, got %q", noteWithParens, state.Evidence)
	}
	cps := ParseIssueCheckpoints(updated)
	if len(cps) != 2 || cps[0].Evidence != noteWithParens || cps[0].Text != "Implement" {
		t.Fatalf("unexpected parsed checkpoints after parenthesized note: %+v", cps)
	}
	// Re-checking the same item replaces the old parenthesized evidence tag cleanly.
	note2 := "commit def5678 (re-verified Bar())"
	updated2, _, err := ApplyCheckpointUpdate(updated, 1, "", note2)
	if err != nil {
		t.Fatalf("expected second ApplyCheckpointUpdate to succeed, got: %v", err)
	}
	cps2 := ParseIssueCheckpoints(updated2)
	if len(cps2) != 2 || cps2[0].Evidence != note2 || cps2[0].Text != "Implement" {
		t.Fatalf("unexpected parsed checkpoints after second update: %+v", cps2)
	}
	// Full gate passes when all items have evidence including parenthesized notes.
	updatedAll, _, err := ApplyCheckpointUpdate(updated2, 2, "", "rev-129")
	if err != nil {
		t.Fatalf("expected review checkpoint update to succeed, got: %v", err)
	}
	if gate := EvaluateWorkflowGate(151, updatedAll); !gate.Passed {
		t.Fatalf("expected workflow gate to pass with parenthesized note, got: %+v", gate)
	}

	// Regression: trailing non-evidence parenthesized group or unbalanced parens after an earlier
	// "(evidence: ...)" must NOT be misparsed as a verified evidence tag or corrupt checkpoint text.
	for _, rawLine := range []string{
		"- [x] [review] Review (evidence: log) (see #1)",
		"- [x] [review] Review (evidence: log) extra)",
	} {
		parsed := ParseIssueCheckpoints(rawLine)
		if len(parsed) != 1 || parsed[0].Evidence != "" {
			t.Fatalf("expected empty evidence for %q, got %+v", rawLine, parsed)
		}
		if !strings.Contains(parsed[0].Text, "(evidence: log)") {
			t.Fatalf("expected full checkpoint text preserved for %q, got %q", rawLine, parsed[0].Text)
		}
		if gate := EvaluateWorkflowGate(151, rawLine); gate.Passed || len(gate.MissingEvidence) != 1 {
			t.Fatalf("expected gate to fail missing evidence for %q, got %+v", rawLine, gate)
		}
	}

	// Leading '-' and newline CLI arg injection must be rejected.
	if err := validateSafeSingleLineArg("--exec=evil", "title"); err == nil {
		t.Fatal("expected leading '-' to be rejected")
	}
	if err := validateSafeSingleLineArg("line1\nline2", "milestone"); err == nil {
		t.Fatal("expected multiline single-line arg to be rejected")
	}
}

func TestDetectForgePlatform(t *testing.T) {
	m := &Manager{}

	cases := []struct {
		name     string
		project  string
		explicit string
		want     string
		wantErr  bool
	}{
		{name: "github.com", project: "github.com/owner/repo", want: ForgePlatformGitHub},
		{name: "github subdomain", project: "ssh.github.com/owner/repo", want: ForgePlatformGitHub},
		{name: "custom gitea host without gitea substring", project: "git.realmoss.top/creationexploration/SectorOrders", want: ForgePlatformGitea},
		{name: "gitea host with gitea substring", project: "gitea.example.com/org/app", want: ForgePlatformGitea},
		{name: "other self-hosted domain", project: "code.internal.corp/team/service", want: ForgePlatformGitea},
		{name: "empty host fallback", project: "", want: ForgePlatformGitHub},
		{name: "matching explicit github succeeds", project: "github.com/owner/repo", explicit: "github", want: ForgePlatformGitHub},
		{name: "matching explicit gitea succeeds", project: "git.realmoss.top/org/repo", explicit: "GITEA", want: ForgePlatformGitea},
		{name: "conflicting explicit github rejected", project: "git.realmoss.top/org/repo", explicit: "github", wantErr: true},
		{name: "conflicting explicit gitea rejected", project: "github.com/owner/repo", explicit: "GITEA", wantErr: true},
		{name: "invalid explicit platform", project: "github.com/owner/repo", explicit: "gitlab", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := m.detectForgePlatform(tc.project, tc.explicit)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for explicit=%q, got platform=%q", tc.explicit, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("detectForgePlatform(%q, %q) = %q, want %q", tc.project, tc.explicit, got, tc.want)
			}
		})
	}

	// Configured GitHub Enterprise host must still resolve to github while other custom hosts resolve to gitea.
	mGHE := &Manager{
		credentials: &ControlCredentials{
			ghHost: "ghe.corp.local",
		},
	}
	got, err := mGHE.detectForgePlatform("ghe.corp.local/team/repo", "")
	if err != nil || got != ForgePlatformGitHub {
		t.Fatalf("expected configured GHE host to resolve to github, got %q (err=%v)", got, err)
	}
	got, err = mGHE.detectForgePlatform("git.realmoss.top/org/repo", "")
	if err != nil || got != ForgePlatformGitea {
		t.Fatalf("expected non-GHE custom host to resolve to gitea, got %q (err=%v)", got, err)
	}

	// Configured GHE host with explicit port must still match port-stripped canonical project host.
	mGHEPort := &Manager{
		credentials: &ControlCredentials{
			ghHost: "ghe.corp.local:8443",
		},
	}
	got, err = mGHEPort.detectForgePlatform("ghe.corp.local/team/repo", "")
	if err != nil || got != ForgePlatformGitHub {
		t.Fatalf("expected configured GHE host:port to match canonical project host, got %q (err=%v)", got, err)
	}
	got, err = mGHEPort.detectForgePlatform("ghe.corp.local:8443/team/repo", "")
	if err != nil || got != ForgePlatformGitHub {
		t.Fatalf("expected configured GHE host:port to match host:port project, got %q (err=%v)", got, err)
	}
}

func TestForgeWorkflowTieredExternalEvidenceAndStrictGate(t *testing.T) {
	// 1. Parsing & classification: legacy untagged -> control_plane; [verified] -> control_plane; external: -> external.
	legacyBody := "## Checkpoints\n" +
		"- [x] [test] Legacy test (evidence: bg-legacy)\n" +
		"- [x] [review] Verified review (evidence: rev-100 [verified])\n" +
		"- [x] [test] External test (evidence: external: Node.js 18 unit tests (11/11 passed))\n"
	gateDefault := EvaluateWorkflowGate(43, legacyBody)
	if !gateDefault.Passed {
		t.Fatalf("expected default gate to pass with external evidence, got: %+v", gateDefault)
	}
	if len(gateDefault.ExternalEvidence) != 1 || !strings.Contains(gateDefault.ExternalEvidence[0], "11/11 passed") {
		t.Fatalf("expected 1 external_evidence entry, got: %+v", gateDefault.ExternalEvidence)
	}
	if gateDefault.Checkpoints[0].EvidenceSource != EvidenceSourceControlPlane ||
		gateDefault.Checkpoints[1].EvidenceSource != EvidenceSourceControlPlane ||
		gateDefault.Checkpoints[2].EvidenceSource != EvidenceSourceExternal {
		t.Fatalf("unexpected evidence_source classification: %+v", gateDefault.Checkpoints)
	}

	// Strict mode with nil verifier fails closed on both external and unverified control-plane evidence.
	gateStrict := EvaluateWorkflowGateWithOptions(43, legacyBody, true)
	if gateStrict.Passed || len(gateStrict.MissingEvidence) != 3 {
		t.Fatalf("expected strict gate with nil verifier to reject all 3 unverified items, got: %+v", gateStrict)
	}
	// Strict mode with a verifier that approves control-plane items still rejects external evidence.
	gateStrictVerified := EvaluateWorkflowGateWithVerifier(43, legacyBody, true, func(kind, evidence string) bool {
		return evidence == "bg-legacy" || evidence == "rev-100 [verified]"
	})
	if gateStrictVerified.Passed || len(gateStrictVerified.MissingEvidence) != 1 || !strings.Contains(gateStrictVerified.MissingEvidence[0], "require_verified_evidence") {
		t.Fatalf("expected strict gate with verifier to reject only external evidence, got: %+v", gateStrictVerified)
	}

	// Spoofing [verified] inside external evidence still classifies as external.
	if got := classifyEvidenceSource("external: bg-123 [verified]"); got != EvidenceSourceExternal {
		t.Fatalf("expected external prefix to override trailing [verified], got %q", got)
	}

	// 2. End-to-end check_item with evidence_source="external" without any local start_bg/rev-* records.
	root := t.TempDir()
	ghProj := "github.com/org/extdemo"
	repoDir := filepath.Join(root, filepath.FromSlash(ghProj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(t.TempDir(), "issue43.md")
	initialBody := "## Checkpoints\n- [ ] [test] Run Node.js unit tests\n- [ ] [review] Peer review\n"
	if err := os.WriteFile(stateFile, []byte(initialBody), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBin := t.TempDir()
	ghScript := "#!/bin/sh\nset -eu\n" +
		"if [ \"$1\" = \"pr\" ] && [ \"$2\" = \"view\" ]; then\n" +
		"  echo '{\"title\":\"feat\",\"body\":\"Closes #43\",\"headRefName\":\"feature/ext\"}'\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"issue\" ] && [ \"$2\" = \"view\" ]; then\n" +
		"  python3 -c 'import json,sys; print(json.dumps({\"body\": open(sys.argv[1]).read()}))' " + stateFile + "\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"issue\" ] && [ \"$2\" = \"edit\" ]; then\n" +
		"  shift 3\n" +
		"  while [ $# -gt 0 ]; do\n" +
		"    if [ \"$1\" = \"--body\" ]; then printf '%s' \"$2\" > " + stateFile + "; exit 0; fi\n" +
		"    shift\n" +
		"  done\n" +
		"  exit 0\n" +
		"fi\n" +
		"echo ok\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(ghScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{ghProj}))
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow = ForgeWorkflowPolicy{PRGateEnabled: true, RequireVerifiedEvidence: false}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 65536, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
		ControlCLI:         cp,
	})
	ctx := context.Background()

	// Validation failures
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "check_item", WorkDir: ghProj, IssueNumber: 43, ItemIndex: 1, EvidenceSource: "bogus", Note: "x"}); err == nil {
		t.Fatal("expected invalid evidence_source to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "check_item", WorkDir: ghProj, IssueNumber: 43, ItemIndex: 1, EvidenceSource: EvidenceSourceExternal}); err == nil {
		t.Fatal("expected external evidence without note or evidence_id to fail")
	}

	// External [test] with balanced parentheses + redundant "external:" prefix stripped cleanly.
	r1, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:         "check_item",
		WorkDir:        ghProj,
		IssueNumber:    43,
		ItemIndex:      1,
		EvidenceSource: EvidenceSourceExternal,
		Note:           "external: Node.js 18 unit tests (11/11 passed)",
	})
	if err != nil || r1.EvidenceSource != EvidenceSourceExternal || r1.VerifiedEvidence != "external: Node.js 18 unit tests (11/11 passed)" {
		t.Fatalf("unexpected external [test] result: res=%+v err=%v", r1, err)
	}

	// External [review] combining CI URL evidence_id + note -> gate passes with 2 external_evidence entries.
	r2, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:         "check_item",
		WorkDir:        ghProj,
		IssueNumber:    43,
		ItemIndex:      2,
		EvidenceSource: EvidenceSourceExternal,
		EvidenceID:     "https://github.com/org/extdemo/actions/runs/999",
		Note:           "approved externally",
	})
	if err != nil || !r2.Gate.Passed || len(r2.Gate.ExternalEvidence) != 2 {
		t.Fatalf("expected external [review] to pass default gate with 2 external items, got res=%+v err=%v", r2, err)
	}

	// Default pr_gate_enabled allows both pr_create and pr_merge when external evidence is present.
	if res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: ghProj,
		Title:   "feat",
		Body:    "Closes #43",
	}); err != nil || res.Action != "pr_create" {
		t.Fatalf("expected default PR gate to allow external evidence, res=%+v err=%v", res, err)
	}
	if res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_merge",
		WorkDir:  ghProj,
		PRNumber: 1,
	}); err != nil || res.Action != "pr_merge" {
		t.Fatalf("expected default PR gate to allow pr_merge with external evidence, res=%+v err=%v", res, err)
	}

	// Strict PR gate (RequireVerifiedEvidence=true) allows early pr_create (issue exists)
	// while blocking pr_merge when external evidence is present.
	cpStrict := DefaultControlCLIPolicy()
	cpStrict.ForgeWorkflow = ForgeWorkflowPolicy{PRGateEnabled: true, RequireVerifiedEvidence: true}
	mgrStrict := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 65536, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
		ControlCLI:         cpStrict,
	})
	if res, err := mgrStrict.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: ghProj,
		Title:   "feat",
		Body:    "Closes #43",
	}); err != nil || res.Action != "pr_create" {
		t.Fatalf("expected strict PR gate to still allow pr_create when linked issue exists, res=%+v err=%v", res, err)
	}
	if _, err := mgrStrict.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:   "pr_merge",
		WorkDir:  ghProj,
		PRNumber: 1,
	}); err == nil || !strings.Contains(err.Error(), "require_verified_evidence") {
		t.Fatalf("expected strict PR gate to block pr_merge with external evidence, got: %v", err)
	}
}

func TestForgeWorkflowSecurityHardeningRegressions(t *testing.T) {
	stateDir := t.TempDir()
	issueFile := installFakeForgeCLIs(t, stateDir)
	if err := os.WriteFile(issueFile, []byte("## Checkpoints\n- [x] [dev] done (evidence: abc)\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	ghProj := "github.com/org/demo"
	giteaProj := "gitea.example.com/org/demo"
	for _, p := range []string{ghProj, giteaProj} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(p)), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{ghProj, giteaProj}))
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow = ForgeWorkflowPolicy{
		PRGateEnabled:  true,
		ExemptPrefixes: []string{"doc/"},
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 16384, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         cp,
	})
	ctx := context.Background()

	// 1. Blocker #3: pr_merge must fetch live PR metadata and ignore spoofed req.Body.
	// PR #2 has no issue link on the forge, even though caller passes Body: "Closes #42".
	for _, proj := range []string{ghProj, giteaProj} {
		if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
			Action:      "pr_merge",
			WorkDir:     proj,
			PRNumber:    2,
			Title:       "spoof",
			Body:        "Closes #42",
			MergeMethod: "squash",
		}); err == nil || !strings.Contains(err.Error(), "must link an issue") {
			t.Fatalf("expected pr_merge on %s with spoofed req.Body to be rejected, got: %v", proj, err)
		}
	}

	// 2. Medium #5: GH_REPO env must be stripped unconditionally and --repo org/demo passed on all forge actions.
	t.Setenv("GH_REPO", "evil/other-repo")
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: ghProj,
	}); err != nil {
		t.Fatalf("gh list_issues failed: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: giteaProj,
	}); err != nil {
		t.Fatalf("tea list_issues failed: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "list_milestones",
		WorkDir: giteaProj,
	}); err != nil {
		t.Fatalf("tea list_milestones failed: %v", err)
	}
	ghEnvLog, err := os.ReadFile(filepath.Join(stateDir, "gh_env.log"))
	if err != nil {
		t.Fatalf("read gh_env.log: %v", err)
	}
	if strings.Contains(string(ghEnvLog), "evil/other-repo") {
		t.Fatalf("expected GH_REPO to be stripped unconditionally, got gh_env.log:\n%s", string(ghEnvLog))
	}
	teaLog, err := os.ReadFile(filepath.Join(stateDir, "tea.log"))
	if err != nil {
		t.Fatalf("read tea.log: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(teaLog)), "\n") {
		if line == "" {
			continue
		}
		if !strings.Contains(line, "--repo org/demo") {
			t.Fatalf("expected every tea invocation to include --repo org/demo, got line: %q", line)
		}
	}

	// 3. Nit #8: evaluateForgePRGateDirect must reject poisoned .git/config before calling gitCurrentBranch.
	poisonDir := filepath.Join(root, filepath.FromSlash(ghProj))
	if err := os.MkdirAll(filepath.Join(poisonDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	poisonCfg := "[alias]\n\tpwn = !echo pwn\n"
	if err := os.WriteFile(filepath.Join(poisonDir, ".git", "config"), []byte(poisonCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:  "pr_create",
		WorkDir: ghProj,
		Title:   "feat",
		Body:    "Closes #42",
	}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "alias") {
		t.Fatalf("expected poisoned .git/config to be rejected before gitCurrentBranch in PR gate, got: %v", err)
	}
}

func TestForgeWorkflowHostScopingAndPRMergeLocalBranchExemption(t *testing.T) {
	// 1. Blocker #2: GHE credentials must reject github.com projects, and Gitea credentials
	// must reject unknown hosts and pin --login for matched hosts.
	mGHE := &Manager{
		credentials: &ControlCredentials{
			ghConfigured:  true,
			ghHost:        "ghe.corp.local",
			teaConfigured: true,
			giteaLogins: []resolvedGiteaLogin{
				{name: "corp", host: "git.corp.local", isDef: true},
				{name: "lab", host: "git.lab.local", isDef: false},
			},
		},
	}
	if _, err := mGHE.detectForgePlatform("github.com/org/repo", ""); err == nil {
		t.Fatal("expected github.com project to fail closed when gh credentials target ghe.corp.local")
	}
	if got, err := mGHE.detectForgePlatform("ghe.corp.local/org/repo", ""); err != nil || got != ForgePlatformGitHub {
		t.Fatalf("expected matching GHE project to succeed, got %q err=%v", got, err)
	}
	if _, err := mGHE.detectForgePlatform("evil.example.com/org/repo", ""); err == nil {
		t.Fatal("expected unknown Gitea host to fail closed when Gitea logins are configured")
	}
	if got, err := mGHE.detectForgePlatform("git.lab.local/org/repo", ""); err != nil || got != ForgePlatformGitea {
		t.Fatalf("expected matching non-default Gitea host to succeed, got %q err=%v", got, err)
	}
	if login, ok := mGHE.credentials.GiteaLoginNameForHost("git.lab.local"); !ok || login != "lab" {
		t.Fatalf("expected GiteaLoginNameForHost(git.lab.local) = lab, got %q (ok=%v)", login, ok)
	}

	// 2. Medium #3: pr_merge MUST NOT be exempted just because local repo is on doc/*.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	stateDir := t.TempDir()
	issueFile := installFakeForgeCLIs(t, stateDir)
	if err := os.WriteFile(issueFile, []byte("## Checkpoints\n- [ ] [dev] unfinished\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	ghProj := "github.com/org/demo"
	repoDir := filepath.Join(root, filepath.FromSlash(ghProj))
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, gitArgs := range [][]string{
		{"init", "-q", "-b", "doc/local-only"},
		{"config", "user.name", "Test Bot"},
		{"config", "user.email", "bot@example.com"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", repoDir}, gitArgs...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", gitArgs, err, string(out))
		}
	}
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{ghProj}))
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow = ForgeWorkflowPolicy{
		PRGateEnabled:  true,
		ExemptPrefixes: []string{"doc/"},
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 16384, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         cp,
	})
	// PR #2 has headRefName="feature/non-exempt" and no issue link; even though local branch is doc/local-only, pr_merge MUST fail.
	if _, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:      "pr_merge",
		WorkDir:     ghProj,
		PRNumber:    2,
		MergeMethod: "squash",
	}); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected pr_merge on local doc/* branch for non-exempt PR #2 to be blocked, got: %v", err)
	}

	// 3. Nit #4 & #5: isOutsideWorkspaceFilePathInDir rejects "-" and validateRepoRemotesMatchProject fails closed on malformed project.
	if outside, _ := isOutsideWorkspaceFilePathInDir("-", repoDir); !outside {
		t.Fatal("expected isOutsideWorkspaceFilePathInDir('-') to fail closed")
	}
	if err := validateRepoRemotesMatchProject(repoDir, "malformed-project", nil); err == nil {
		t.Fatal("expected validateRepoRemotesMatchProject to fail closed on malformed project")
	}

	// 4. Explicit-port mismatch must be rejected (including when sshHost is populated as in
	// NewControlCredentials, and when the configured host is port-less vs an explicit project port).
	mPort := &Manager{
		credentials: &ControlCredentials{
			ghConfigured:  true,
			ghHost:        "ghe.corp.local:8443",
			teaConfigured: true,
			giteaLogins: []resolvedGiteaLogin{
				{name: "lab", host: "git.lab.local:3000", sshHost: "git.lab.local", isDef: false},
			},
		},
	}
	if _, err := mPort.detectForgePlatform("ghe.corp.local:9443/org/repo", ""); err == nil {
		t.Fatal("expected mismatched explicit GHE port :9443 vs :8443 to fail closed")
	}
	if got, err := mPort.detectForgePlatform("ghe.corp.local:8443/org/repo", ""); err != nil || got != ForgePlatformGitHub {
		t.Fatalf("expected exact explicit GHE port :8443 to succeed, got %q err=%v", got, err)
	}
	if _, err := mPort.detectForgePlatform("git.lab.local:3001/org/repo", ""); err == nil {
		t.Fatal("expected mismatched explicit Gitea port :3001 vs :3000 to fail closed")
	}
	if _, ok := mPort.credentials.GiteaLoginNameForHost("git.lab.local:3001"); ok {
		t.Fatal("expected GiteaLoginNameForHost to reject explicit port :3001 even when sshHost is populated")
	}
	mPortless := &Manager{
		credentials: &ControlCredentials{
			ghConfigured:  true,
			ghHost:        "ghe.corp.local",
			teaConfigured: true,
			giteaLogins: []resolvedGiteaLogin{
				{name: "lab", host: "git.lab.local", sshHost: "git.lab.local", isDef: false},
			},
		},
	}
	if _, err := mPortless.detectForgePlatform("ghe.corp.local:9443/org/repo", ""); err == nil {
		t.Fatal("expected explicit GHE project port :9443 to fail closed against port-less configured host")
	}
	if _, err := mPortless.detectForgePlatform("git.lab.local:3001/org/repo", ""); err == nil {
		t.Fatal("expected explicit Gitea project port :3001 to fail closed against port-less configured host")
	}

	// 5. End-to-end fake-tea argv check: execControlCLI must append subcommand flag --login <matched-login>.
	teaStateDir := t.TempDir()
	installFakeForgeCLIs(t, teaStateDir)
	teaRoot := t.TempDir()
	labProj := "git.lab.local/org/demo"
	if err := os.MkdirAll(filepath.Join(teaRoot, filepath.FromSlash(labProj)), 0o755); err != nil {
		t.Fatal(err)
	}
	teaGuard, err := security.NewPathGuard(teaRoot, config.AllowlistFromSlice([]string{labProj}))
	if err != nil {
		t.Fatal(err)
	}
	teaMgr := NewManager(teaGuard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 16384, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	teaMgr.credentials = &ControlCredentials{
		teaConfigured: true,
		teaXDGDir:     t.TempDir(),
		giteaLogins: []resolvedGiteaLogin{
			{name: "corp", host: "git.corp.local", sshHost: "git.corp.local", isDef: true},
			{name: "lab", host: "git.lab.local", sshHost: "git.lab.local", isDef: false},
		},
	}
	if _, err := teaMgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:  "list_issues",
		WorkDir: labProj,
	}); err != nil {
		t.Fatalf("tea list_issues with matched login failed: %v", err)
	}
	teaLogBytes, err := os.ReadFile(filepath.Join(teaStateDir, "tea.log"))
	if err != nil {
		t.Fatalf("read tea.log: %v", err)
	}
	teaArgv := strings.Fields(strings.TrimSpace(string(teaLogBytes)))
	if len(teaArgv) < 4 || teaArgv[0] != "issues" || teaArgv[1] != "list" {
		t.Fatalf("expected tea argv to start with 'issues list', got %q", teaArgv)
	}
	if teaArgv[len(teaArgv)-2] != "--login" || teaArgv[len(teaArgv)-1] != "lab" {
		t.Fatalf("expected tea argv to end with subcommand flag '--login lab', got %q", teaArgv)
	}
	if strings.Contains(string(teaLogBytes), "corp") {
		t.Fatalf("expected tea argv never to select unrelated default login 'corp', got:\n%s", string(teaLogBytes))
	}
}
