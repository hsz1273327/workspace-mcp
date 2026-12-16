package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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
if [ "$1" = "issue" ] && [ "$2" = "view" ]; then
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

	guard, err := security.NewPathGuard(root, []string{ghProj, giteaProj})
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

	// 3. gh pr create while checkpoints are unchecked -> BLOCKED by PR gate,
	//    even if the PR body tries to self-exempt via Workflow-Gate-Exempt:.
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--title", "feat", "--body", "Closes #42\nWorkflow-Gate-Exempt: bypass"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "unchecked") {
		t.Fatalf("expected gh pr create to be blocked even with Workflow-Gate-Exempt trailer, got: %v", err)
	}

	// 4. tea pulls create without Closes #N -> BLOCKED by PR gate.
	if _, err := mgr.RunControlCLI(ctx, giteaProj, giteaProj, "tea", []string{"pulls", "create", "--title", "feat", "--description", "no issue link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected tea pulls create without issue link to be blocked, got: %v", err)
	}

	// 5. Record real passing bg test task and rev-* task for ghProj.
	bgInfo, err := mgr.StartBG(ghProj, ghProj, "echo ok", 10*time.Second)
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

	// 7. Now gh pr create AND tea pulls merge SUCCEED!
	if res, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--title", "feat", "--body", "Closes #42"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected gh pr create to pass gate after checkpoints cleared, res=%+v err=%v", res, err)
	}
	// Cross-repository --repo / -R overrides (including leading flags and compact -Rother/repo)
	// MUST be blocked even when local #42 checkpoints are cleared.
	for _, args := range [][]string{
		{"pr", "create", "--repo", "other/repo", "--title", "feat", "--body", "Closes #42"},
		{"-R", "other/repo", "pr", "create", "--title", "feat", "--body", "Closes #42"},
		{"pr", "create", "-Rother/repo", "--title", "feat", "--body", "Closes #42"},
		{"pr", "create", "-R", "org/demo", "-R", "other/repo", "--title", "feat", "--body", "Closes #42"},
	} {
		if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", args, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-repository") {
			t.Fatalf("expected cross-repository gh %v to be blocked, got: %v", args, err)
		}
	}
	// Duplicate `--body` last-wins: `--body "Closes #42" --body "no link"` must NOT bypass PR gate.
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--title", "feat", "--body", "Closes #42", "--body", "no link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected duplicate `--body` shadowing not to bypass PR gate, got: %v", err)
	}
	// Passing `-h` as the value of `--body` must NOT spoof `--help` to bypass PR gate.
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--title", "feat", "--body", "-h"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected `--body -h` not to bypass PR gate, got: %v", err)
	}
	// Leading global flag before `tea pulls create` must still trigger PR gate.
	if _, err := mgr.RunControlCLI(ctx, giteaProj, giteaProj, "tea", []string{"--output", "json", "pulls", "create", "--title", "feat", "--description", "no link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected leading-flag `tea --output json pulls create` to trigger PR gate, got: %v", err)
	}
	// Genuine `--help` in flag position is still allowed.
	if ok, _ := detectPRCreateOrMerge("gh", []string{"pr", "create", "--help"}); ok {
		t.Fatal("expected genuine `gh pr create --help` not to be treated as a PR mutation")
	}
	if res, err := mgr.RunControlCLI(ctx, giteaProj, giteaProj, "tea", []string{"pulls", "merge", "--description", "Closes #42"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected tea pulls merge to pass gate after checkpoints cleared, res=%+v err=%v", res, err)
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
		{name: "explicit github overrides custom host", project: "git.realmoss.top/org/repo", explicit: "github", want: ForgePlatformGitHub},
		{name: "explicit gitea overrides github.com", project: "github.com/owner/repo", explicit: "GITEA", want: ForgePlatformGitea},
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

	// Strict mode rejects external evidence in MissingEvidence.
	gateStrict := EvaluateWorkflowGateWithOptions(43, legacyBody, true)
	if gateStrict.Passed || len(gateStrict.MissingEvidence) != 1 || !strings.Contains(gateStrict.MissingEvidence[0], "require_verified_evidence") {
		t.Fatalf("expected strict gate to reject external evidence, got: %+v", gateStrict)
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

	guard, err := security.NewPathGuard(root, []string{ghProj})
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

	// Default pr_gate_enabled allows PR create when external evidence is present.
	if res, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--title", "feat", "--body", "Closes #43"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected default PR gate to allow external evidence, res=%+v err=%v", res, err)
	}

	// Strict PR gate (RequireVerifiedEvidence=true) blocks PR create when external evidence is present.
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
	if _, err := mgrStrict.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--title", "feat", "--body", "Closes #43"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "require_verified_evidence") {
		t.Fatalf("expected strict PR gate to block external evidence, got: %v", err)
	}
}

func TestForgeWorkflowDocsEvidenceClassificationAndGiteaCreateLabels(t *testing.T) {
	root := t.TempDir()
	giteaProj := "git.realmoss.top/org/demo"
	giteaDir := filepath.Join(root, filepath.FromSlash(giteaProj))
	if err := os.MkdirAll(giteaDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ghProj := "github.com/org/docsdemo"
	ghDir := filepath.Join(root, filepath.FromSlash(ghProj))
	if err := os.MkdirAll(ghDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghDir, "app.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, gitArgs := range [][]string{
		{"init"}, {"config", "user.email", "test@example.com"}, {"config", "user.name", "Tester"},
		{"add", "app.go"}, {"commit", "-m", "init"},
	} {
		cmd := exec.Command("git", gitArgs...)
		cmd.Dir = ghDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", gitArgs, err, string(out))
		}
	}

	stateFile := filepath.Join(t.TempDir(), "issue.md")
	initialBody := "## Checkpoints\n- [ ] [docs] Sync bilingual docs\n"
	if err := os.WriteFile(stateFile, []byte(initialBody), 0o600); err != nil {
		t.Fatal(err)
	}
	fakeBin := t.TempDir()
	ghScript := "#!/bin/sh\nset -eu\n" +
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

	guard, err := security.NewPathGuard(root, []string{giteaProj, ghProj})
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 65536, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
		ControlCLI:         cp,
	})
	ctx := context.Background()

	// An app.go-only commit without any documentation changes must be rejected for control-plane [docs].
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 7,
		ItemIndex:   1,
		EvidenceID:  "2026-05-01",
	}); err == nil || !strings.Contains(err.Error(), "no staged or modified documentation files found") {
		t.Fatalf("expected [docs] check without documentation changes to fail, got: %v", err)
	}

	// Stage an actual documentation file so control-plane [docs] verification inspects active docs.
	if err := os.WriteFile(filepath.Join(ghDir, "README.md"), []byte("# Docs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, gitArgs := range [][]string{{"add", "README.md"}} {
		cmd := exec.Command("git", gitArgs...)
		cmd.Dir = ghDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", gitArgs, err, string(out))
		}
	}

	// [docs] evidence_id carrying an [external] marker must report consistent EvidenceSource with Gate.
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 7,
		ItemIndex:   1,
		EvidenceID:  "2026-05-01 [external]",
	})
	if err != nil {
		t.Fatalf("check_item [docs] failed: %v", err)
	}
	if res.EvidenceSource != EvidenceSourceExternal || len(res.Gate.ExternalEvidence) != 1 {
		t.Fatalf("expected [docs] external marker classification parity, got source=%q gate=%+v", res.EvidenceSource, res.Gate)
	}

	// Gitea create_issue must reject commas inside a label name (matching list_issues).
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:     "create_issue",
		WorkDir:    giteaProj,
		Title:      "Test comma label",
		Background: "Validate Gitea comma-label rejection",
		Scope:      "Unit test",
		Checkpoints: []WorkflowCheckpointInput{
			{Kind: "test", Text: "Run unit tests"},
		},
		Labels: []string{"bug,p1"},
	}); err == nil || !strings.Contains(err.Error(), "comma") {
		t.Fatalf("expected Gitea create_issue comma-label rejection, got: %v", err)
	}
}

func TestForgeWorkflowPRGateGlobalFlagsCrossHostAndDirtyDocs(t *testing.T) {
	root := t.TempDir()
	ghProj := "github.com/org/gatedemo"
	ghDir := filepath.Join(root, filepath.FromSlash(ghProj))
	if err := os.MkdirAll(ghDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, gitArgs := range [][]string{
		{"init"},
		{"config", "user.name", "Tester"},
		{"config", "user.email", "tester@example.com"},
	} {
		cmd := exec.Command("git", gitArgs...)
		cmd.Dir = ghDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", gitArgs, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(ghDir, "README.md"), []byte("# Docs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghDir, "app.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, gitArgs := range [][]string{{"add", "README.md", "app.go"}, {"commit", "-m", "docs: add README"}} {
		cmd := exec.Command("git", gitArgs...)
		cmd.Dir = ghDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", gitArgs, err, string(out))
		}
	}
	// Dirty non-doc working-tree change after committed docs in HEAD.
	if err := os.WriteFile(filepath.Join(ghDir, "app.go"), []byte("package main\n// dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeBin := t.TempDir()
	issueBody := "## Checkpoints\n- [ ] [docs] Update README\n"
	ghStub := "#!/bin/sh\nif [ \"$1\" = \"issue\" ] && [ \"$2\" = \"view\" ]; then\n  printf '{\"body\":%s}\\n' " + strconv.Quote(strconv.Quote(issueBody)) + "\n  exit 0\nfi\necho '{\"ok\":true}'\n"
	teaStub := "#!/bin/sh\necho '{\"ok\":true}'\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(ghStub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fakeBin, "tea"), []byte(teaStub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(root, []string{ghProj})
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow.PRGateEnabled = true
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 65536, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
		ControlCLI:         cp,
	})
	ctx := context.Background()

	// 1. Global flags --hostname (gh) and --config (tea) must NOT shift positionals and bypass PR gate.
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"--hostname", "github.com", "pr", "create", "--title", "feat", "--body", "no issue link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected gh --hostname pr create without issue link to be blocked, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "tea", []string{"--config", "/tmp/tea.yml", "pulls", "create", "--title", "feat", "--description", "no issue link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected tea --config pulls create without issue link to be blocked, got: %v", err)
	}

	// 2. Cross-host --repo with matching owner/repo slug must be blocked.
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--repo", "ghe.example.com/org/gatedemo", "--title", "feat", "--body", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-repository") {
		t.Fatalf("expected cross-host --repo to be blocked, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "--repo", "https://other.example/org/gatedemo.git", "--title", "feat", "--body", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-repository") {
		t.Fatalf("expected cross-host URL --repo to be blocked, got: %v", err)
	}

	// 3. [docs] verification must NOT pass on HEAD-only docs when only non-doc files are dirty; external note is required.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 1,
		ItemIndex:   1,
	}); err == nil || !strings.Contains(err.Error(), "no staged or modified documentation files found") {
		t.Fatalf("expected [docs] check without staged/modified docs to fail, got: %v", err)
	}
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:         "check_item",
		WorkDir:        ghProj,
		IssueNumber:    1,
		ItemIndex:      1,
		EvidenceSource: EvidenceSourceExternal,
		Note:           "Docs-Reviewed: no-change",
	})
	if err != nil {
		t.Fatalf("expected [docs] external check to succeed, got: %v", err)
	}
	if res.EvidenceSource != EvidenceSourceExternal {
		t.Fatalf("expected external evidence source, got %q", res.EvidenceSource)
	}

	// Verify project-level git_commit_policy enabled=false cannot bypass [docs] bilingual parity check.
	mgr.controlPolicy.gitCommitPolicy.Projects = map[string]GitCommitProjectPolicy{
		ghProj: {Enabled: new(bool)},
	}
	if err := os.WriteFile(filepath.Join(ghDir, "README.zh-CN.md"), []byte("# 文档\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ghDir, "README.md"), []byte("# Updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "check_item",
		WorkDir:     ghProj,
		IssueNumber: 1,
		ItemIndex:   1,
	}); err == nil || !strings.Contains(err.Error(), "README.zh-CN.md") {
		t.Fatalf("expected [docs] check to enforce bilingual parity even when project policy enabled=false, got: %v", err)
	}
	mgr.controlPolicy.gitCommitPolicy.Projects = nil

	// 4. CLI-aware PR gate flag parsing: boolean -d/-m must not swallow -R/--body, and --hostname/-r/--login must be enforced.
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "-d", "-R", "org/other", "--body", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-repository") {
		t.Fatalf("expected gh pr create -d -R org/other to be blocked, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "merge", "-m", "-R", "org/other", "--body", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-repository") {
		t.Fatalf("expected gh pr merge -m -R org/other to be blocked, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"--hostname", "other.example", "-R", "org/gatedemo", "pr", "create", "--body", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("expected gh --hostname other.example to be blocked, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "tea", []string{"-r", "org/other", "pulls", "create", "--description", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "cross-repository") {
		t.Fatalf("expected tea -r org/other to be blocked, got: %v", err)
	}
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "tea", []string{"--login", "other", "pulls", "create", "--description", "no link"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "explicit login overrides") {
		t.Fatalf("expected tea --login other without issue link to be blocked by PR gate, got: %v", err)
	}
	// Boolean -d on gh pr create must NOT swallow --body (verified after issue #1 is checked).
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "gh", []string{"pr", "create", "-d", "--body", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "unchecked:") {
		t.Fatalf("expected gh pr create -d --body 'Closes #1' to inspect issue #1 (not falsely block missing issue link), got: %v", err)
	}
	// When tea credentials are configured, explicit --login overrides on PR mutations must be blocked.
	mgr.mu.Lock()
	mgr.credentials = &ControlCredentials{teaConfigured: false}
	mgr.mu.Unlock()
	if _, err := mgr.RunControlCLI(ctx, ghProj, ghProj, "tea", []string{"--login", "other", "pulls", "create", "--description", "Closes #1"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "explicit login overrides") {
		t.Fatalf("expected tea --login other to be blocked even when teaConfigured=false, got: %v", err)
	}

	// 5. Cross-host explicit platform overrides must be rejected to prevent RBAC host confusion.
	giteaProj := "gitea.example.com/org/gatedemo"
	if err := os.MkdirAll(filepath.Join(root, "gitea.example.com", "org", "gatedemo"), 0o755); err != nil {
		t.Fatal(err)
	}
	guardCross, err := security.NewPathGuard(root, []string{ghProj, giteaProj})
	if err != nil {
		t.Fatal(err)
	}
	mgrCross := NewManager(guardCross, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 65536, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	if _, err := mgrCross.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: giteaProj, Platform: "github"}); err == nil || !strings.Contains(err.Error(), "does not match project host") {
		t.Fatalf("expected gitea project with platform=github to be rejected, got: %v", err)
	}
	if _, err := mgrCross.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: ghProj, Platform: "gitea"}); err == nil || !strings.Contains(err.Error(), "not permitted for GitHub host") {
		t.Fatalf("expected github project with platform=gitea to be rejected, got: %v", err)
	}
	mgrCross.mu.Lock()
	mgrCross.credentials = &ControlCredentials{ghHost: "ghe.example.com"}
	mgrCross.mu.Unlock()
	gheProj := "ghe.example.com/org/gatedemo"
	if err := os.MkdirAll(filepath.Join(root, "ghe.example.com", "org", "gatedemo"), 0o755); err != nil {
		t.Fatal(err)
	}
	guardGHE, err := security.NewPathGuard(root, []string{gheProj})
	if err != nil {
		t.Fatal(err)
	}
	mgrGHE := NewManager(guardGHE, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 65536, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	mgrGHE.mu.Lock()
	mgrGHE.credentials = &ControlCredentials{ghHost: "ghe.example.com"}
	mgrGHE.mu.Unlock()
	if _, err := mgrGHE.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "list_issues", WorkDir: gheProj, Platform: "gitea"}); err == nil || !strings.Contains(err.Error(), "configured GitHub host") {
		t.Fatalf("expected GHE project with platform=gitea to be rejected, got: %v", err)
	}

	// 6. Control-plane evidence strictness: reject non-APPROVE rev-* and non-start_bg tasks, and classify docs external: prefix.
	nonBG, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      ghProj,
		RepoRoot:     ghDir,
		WorkDir:      ghDir,
		CommandLabel: "dispatch_subagent",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(taskCtx, "echo", "done"), nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.WaitBG(ctx, nonBG.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.verifyCheckpointEvidence(ctx, ghProj, ghDir, ghDir, "test", nonBG.ID, "", ""); err == nil {
		t.Fatalf("expected [test] verification to reject non-start_bg task %s", nonBG.ID)
	}
	rejRev, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "rev",
		Project:      ghProj,
		RepoRoot:     ghDir,
		WorkDir:      ghDir,
		CommandLabel: "review_code",
		Timeout:      10 * time.Second,
		Prepare: func(taskCtx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(taskCtx, "echo", "REQUEST_CHANGES"), nil, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.WaitBG(ctx, rejRev.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.verifyCheckpointEvidence(ctx, ghProj, ghDir, ghDir, "review", rejRev.ID, "", ""); err == nil {
		t.Fatalf("expected [review] verification to reject REQUEST_CHANGES task %s", rejRev.ID)
	}
	for _, gitArgs := range [][]string{{"add", "README.md", "README.zh-CN.md"}} {
		cmd := exec.Command("git", gitArgs...)
		cmd.Dir = ghDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", gitArgs, err, string(out))
		}
	}
	if _, src, err := mgr.verifyCheckpointEvidence(ctx, ghProj, ghDir, ghDir, "docs", "external:ci-run", "", ""); err != nil || src != EvidenceSourceExternal {
		t.Fatalf("expected [docs] external:ci-run to classify as external, got src=%q err=%v", src, err)
	}

	// 7. Mixed staged unrelated file + unstaged docs edits must evaluate the union for [docs] parity & presence.
	for _, gitArgs := range [][]string{{"commit", "-m", "docs: commit pair"}} {
		cmd := exec.Command("git", gitArgs...)
		cmd.Dir = ghDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v: %s", gitArgs, err, string(out))
		}
	}
	if err := os.WriteFile(filepath.Join(ghDir, "notes.txt"), []byte("unrelated staged change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("git", "add", "notes.txt")
	cmd.Dir = ghDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add notes.txt failed: %v: %s", err, string(out))
	}
	// One-sided unstaged doc edit while notes.txt is staged must fail bilingual parity.
	if err := os.WriteFile(filepath.Join(ghDir, "README.md"), []byte("# Demo v3\n\n[中文](README.zh-CN.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := mgr.verifyCheckpointEvidence(ctx, ghProj, ghDir, ghDir, "docs", "", "", ""); err == nil || !strings.Contains(err.Error(), "README.zh-CN.md") {
		t.Fatalf("expected [docs] check to catch unstaged one-sided doc edit when unrelated file is staged, got: %v", err)
	}
	// Updating the paired unstaged sibling must allow [docs] check to pass.
	if err := os.WriteFile(filepath.Join(ghDir, "README.zh-CN.md"), []byte("# Demo v3 中文\n\n[English](README.md)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ev, src, err := mgr.verifyCheckpointEvidence(ctx, ghProj, ghDir, ghDir, "docs", "", "", ""); err != nil || ev != "docs-verified" || src != EvidenceSourceControlPlane {
		t.Fatalf("expected [docs] check to pass with staged non-doc + paired unstaged docs, got ev=%q src=%q err=%v", ev, src, err)
	}
}

func TestParseForgePRGateCommandPostSubcmdHostname(t *testing.T) {
	// gh pr create --hostname other.example ... must record HostFlags and preserve IsPRMutate.
	p1 := parseForgePRGateCommand("gh", []string{"pr", "create", "--hostname", "other.example", "--body", "Closes #42"})
	if !p1.IsPRMutate || p1.SubAction != "pr create" {
		t.Fatalf("expected IsPRMutate=true subAction='pr create', got %+v", p1)
	}
	if len(p1.HostFlags) != 1 || p1.HostFlags[0] != "other.example" {
		t.Fatalf("expected HostFlags=[other.example], got %+v", p1.HostFlags)
	}

	// gh pr --hostname other.example create ... must not shift positionals or miss HostFlags.
	p2 := parseForgePRGateCommand("gh", []string{"pr", "--hostname", "other.example", "create", "--body", "Closes #42"})
	if !p2.IsPRMutate || p2.SubAction != "pr create" {
		t.Fatalf("expected IsPRMutate=true subAction='pr create', got %+v", p2)
	}
	if len(p2.HostFlags) != 1 || p2.HostFlags[0] != "other.example" {
		t.Fatalf("expected HostFlags=[other.example], got %+v", p2.HostFlags)
	}
}
