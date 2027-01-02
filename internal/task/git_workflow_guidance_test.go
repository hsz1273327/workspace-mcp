package task

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
)

func newTestManagerWithGuidance(t *testing.T, enabled bool) (*Manager, string) {
	return newTestManagerWithGuidanceMode(t, enabled, "")
}

func newTestManagerWithGuidanceMode(t *testing.T, enabled bool, mode workflow.ConfirmationMode) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	projDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout:               5 * time.Second,
		MaxSyncTimeout:                   10 * time.Second,
		MaxBGTasks:                       4,
		MaxRetainedBGTasks:               2,
		DefaultBGTimeout:                 30 * time.Second,
		MaxBGTimeout:                     time.Minute,
		TaskLogRetention:                 time.Hour,
		WorkflowGuidanceEnabled:          enabled,
		WorkflowGuidanceConfirmationMode: mode,
	})
	return mgr, "github.com/org/demo"
}

func initGitRepoForGuidanceTest(t *testing.T, repoDir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	cmds := [][]string{
		{"init", "-q", "-b", "master", repoDir},
		{"-C", repoDir, "config", "user.name", "Test User"},
		{"-C", repoDir, "config", "user.email", "test@example.com"},
	}
	for _, args := range cmds {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	designDir := filepath.Join(repoDir, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatalf("mkdir docs/design: %v", err)
	}
	if err := os.WriteFile(filepath.Join(designDir, "v0.6.0.md"), []byte("# v0.6.0\n"), 0o644); err != nil {
		t.Fatalf("write design doc: %v", err)
	}
	for _, args := range [][]string{
		{"-C", repoDir, "add", "docs/design/v0.6.0.md"},
		{"-C", repoDir, "commit", "-q", "-m", "chore: seed design doc"},
	} {
		if out, err := exec.Command("git", args...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
}

func assertWorkflowGuidanceOmittedInJSON(t *testing.T, res *GitWorkflowResult) {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(GitWorkflowResult): %v", err)
	}
	if strings.Contains(string(raw), `"workflow_guidance"`) {
		t.Fatalf("expected workflow_guidance to be omitted from JSON, got: %s", string(raw))
	}
}

func TestGitWorkflowGuidanceOptInAndGating(t *testing.T) {
	ctx := context.Background()

	// 1. Default disabled: branch_create and switch emit empty workflow_guidance.
	disabledMgr, proj := newTestManagerWithGuidance(t, false)
	defer disabledMgr.Shutdown()
	disabledRepo := filepath.Join(disabledMgr.guard.Root(), filepath.FromSlash(proj))
	initGitRepoForGuidanceTest(t, disabledRepo)

	res, err := disabledMgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/off-check",
	})
	if err != nil {
		t.Fatalf("branch_create (disabled): %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected empty guidance when disabled, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	assertWorkflowGuidanceOmittedInJSON(t, res)

	res, err = disabledMgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "design/off-check",
	})
	if err != nil {
		t.Fatalf("design branch_create (disabled): %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected empty design guidance when disabled, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	assertWorkflowGuidanceOmittedInJSON(t, res)

	// 2. Opt-in enabled manager constructed cleanly via NewManager.
	mgr, proj := newTestManagerWithGuidance(t, true)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	initGitRepoForGuidanceTest(t, repoDir)

	// 3. branch_create on design/ surfaces OnCreate + OnSwitch and docs/design/v0.6.0.md (once).
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "design/kickoff",
	})
	if err != nil {
		t.Fatalf("branch_create (enabled): %v", err)
	}
	wantDesignCreate := workflow.DesignBranchCreateGuidance + " " + workflow.DesignConfirmationPolicy + " " + workflow.DesignBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if res.ExitCode != 0 || res.WorkflowGuidance != wantDesignCreate {
		t.Fatalf("expected design create+switch guidance + single doc hint, got exit=%d guidance=%q want=%q", res.ExitCode, res.WorkflowGuidance, wantDesignCreate)
	}

	// 4. branch_create + switch on feature/ surfaces OnCreate+OnSwitch on create and OnSwitch-only on switch.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/on-check",
	})
	if err != nil {
		t.Fatalf("branch_create feature/on-check: %v", err)
	}
	wantFeatureCreate := workflow.FeatureBranchCreateGuidance + " " + workflow.ConfirmationPolicyOwnerCheck + " " + workflow.FeatureBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if res.ExitCode != 0 || res.WorkflowGuidance != wantFeatureCreate {
		t.Fatalf("expected feature create+switch guidance + single doc hint, got exit=%d guidance=%q want=%q", res.ExitCode, res.WorkflowGuidance, wantFeatureCreate)
	}

	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "design/kickoff",
	})
	if err != nil {
		t.Fatalf("switch design/kickoff: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.WorkflowGuidance, workflow.DesignBranchSwitchGuidance) || !strings.Contains(res.WorkflowGuidance, "Design docs: v0.6.0.md.") {
		t.Fatalf("expected design switch guidance + doc hint, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	if strings.Contains(res.WorkflowGuidance, workflow.DesignBranchCreateGuidance) {
		t.Fatalf("design/ switch should not emit branch_create init guidance: %q", res.WorkflowGuidance)
	}

	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/on-check",
	})
	if err != nil {
		t.Fatalf("switch feature/on-check: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.WorkflowGuidance, workflow.FeatureBranchSwitchGuidance) || !strings.Contains(res.WorkflowGuidance, "Design docs: v0.6.0.md.") {
		t.Fatalf("expected feature switch guidance + doc hint, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	if strings.Contains(res.WorkflowGuidance, workflow.FeatureBranchCreateGuidance) {
		t.Fatalf("feature/ switch should not emit branch_create init guidance: %q", res.WorkflowGuidance)
	}

	// 4a. branch_create + switch on fix/ emit OnCreate+OnSwitch on create and OnSwitch-only on switch.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "fix/on-check",
	})
	if err != nil {
		t.Fatalf("branch_create fix/on-check: %v", err)
	}
	wantFixCreate := workflow.FixBranchCreateGuidance + " " + workflow.ConfirmationPolicyOwnerCheck + " " + workflow.FixBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if res.ExitCode != 0 || res.WorkflowGuidance != wantFixCreate {
		t.Fatalf("expected fix create+switch guidance + single doc hint, got exit=%d guidance=%q want=%q", res.ExitCode, res.WorkflowGuidance, wantFixCreate)
	}

	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "fix/on-check",
	})
	if err != nil {
		t.Fatalf("switch fix/on-check: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.WorkflowGuidance, workflow.FixBranchSwitchGuidance) || !strings.Contains(res.WorkflowGuidance, "Design docs: v0.6.0.md.") {
		t.Fatalf("expected fix switch guidance + doc hint, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	if strings.Contains(res.WorkflowGuidance, workflow.FixBranchCreateGuidance) {
		t.Fatalf("fix/ switch should not emit branch_create init guidance: %q", res.WorkflowGuidance)
	}

	// 4a-review. review/* branch emits OnCreate+OnSwitch on create and OnSwitch-only on switch.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "review/v0.6.0-close",
	})
	if err != nil {
		t.Fatalf("branch_create review/: %v", err)
	}
	wantReviewCreate := workflow.ReviewBranchCreateGuidance + " " + workflow.ReviewBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if res.ExitCode != 0 || res.WorkflowGuidance != wantReviewCreate {
		t.Fatalf("expected review create+switch guidance + single doc hint, got exit=%d guidance=%q want=%q", res.ExitCode, res.WorkflowGuidance, wantReviewCreate)
	}
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "review/v0.6.0-close",
	})
	if err != nil {
		t.Fatalf("switch review/: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.WorkflowGuidance, workflow.ReviewBranchSwitchGuidance) || !strings.Contains(res.WorkflowGuidance, "Design docs: v0.6.0.md.") {
		t.Fatalf("expected review switch guidance + doc hint, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	if strings.Contains(res.WorkflowGuidance, workflow.ReviewBranchCreateGuidance) {
		t.Fatalf("review/ switch should not emit branch_create init guidance: %q", res.WorkflowGuidance)
	}

	// 4a-assets. assets/* branch emits OnCreate+OnSwitch on create and OnSwitch-only on switch without design-doc list.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "assets/ui-icons",
	})
	if err != nil {
		t.Fatalf("branch_create assets/: %v", err)
	}
	wantAssetsCreate := workflow.AssetsBranchCreateGuidance + " " + workflow.ConfirmationPolicyOwnerCheck + " " + workflow.AssetsBranchSwitchGuidance
	if res.ExitCode != 0 || res.WorkflowGuidance != wantAssetsCreate {
		t.Fatalf("expected exact assets create+switch guidance, got exit=%d guidance=%q want=%q", res.ExitCode, res.WorkflowGuidance, wantAssetsCreate)
	}
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "assets/ui-icons",
	})
	if err != nil {
		t.Fatalf("switch assets/: %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != workflow.AssetsBranchSwitchGuidance {
		t.Fatalf("expected exact assets switch guidance, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 4b. doc/* branch emits OnCreate+OnSwitch on create and OnSwitch-only on switch without design-doc list.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "doc/readme-sync",
	})
	if err != nil {
		t.Fatalf("branch_create doc/: %v", err)
	}
	wantDocCreate := workflow.DocBranchCreateGuidance + " " + workflow.ConfirmationPolicyOwnerCheck + " " + workflow.DocBranchSwitchGuidance
	if res.ExitCode != 0 || res.WorkflowGuidance != wantDocCreate {
		t.Fatalf("expected exact doc create+switch guidance, got exit=%d guidance=%q want=%q", res.ExitCode, res.WorkflowGuidance, wantDocCreate)
	}
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "doc/readme-sync",
	})
	if err != nil {
		t.Fatalf("switch doc/: %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != workflow.DocBranchSwitchGuidance {
		t.Fatalf("expected exact doc switch guidance, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}

	// 5. switch to master (unmatched prefix) returns empty guidance.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "master",
	})
	if err != nil {
		t.Fatalf("switch master: %v", err)
	}
	if res.ExitCode != 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected empty guidance on master, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	assertWorkflowGuidanceOmittedInJSON(t, res)

	// 6. Failed switch (non-existent branch) returns empty guidance.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/does-not-exist",
	})
	if err != nil {
		t.Fatalf("switch missing branch returned error instead of non-zero exit: %v", err)
	}
	if res.ExitCode == 0 || res.WorkflowGuidance != "" {
		t.Fatalf("expected non-zero exit and empty guidance on failed switch, got exit=%d guidance=%q", res.ExitCode, res.WorkflowGuidance)
	}
	assertWorkflowGuidanceOmittedInJSON(t, res)

	// 7. Non-branch actions never emit guidance.
	res, err = mgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_list",
		Project: proj,
		WorkDir: proj,
	})
	if err != nil {
		t.Fatalf("branch_list: %v", err)
	}
	if res.WorkflowGuidance != "" {
		t.Fatalf("expected empty guidance on branch_list, got %q", res.WorkflowGuidance)
	}
	assertWorkflowGuidanceOmittedInJSON(t, res)
}

type captureGuidanceNotifier struct {
	ch chan notify.TaskCompletionEvent
}

func (n *captureGuidanceNotifier) NotifyTaskCompleted(_ context.Context, event notify.TaskCompletionEvent) error {
	n.ch <- event
	return nil
}

func TestManagerWorkflowGuidanceEnabledAndNotificationRedaction(t *testing.T) {
	disabledMgr, _ := newTestManagerWithGuidance(t, false)
	defer disabledMgr.Shutdown()
	if disabledMgr.WorkflowGuidanceEnabled() {
		t.Fatal("expected WorkflowGuidanceEnabled() == false on disabled manager")
	}

	enabledMgr, _ := newTestManagerWithGuidance(t, true)
	defer enabledMgr.Shutdown()
	if !enabledMgr.WorkflowGuidanceEnabled() {
		t.Fatal("expected WorkflowGuidanceEnabled() == true on enabled manager")
	}
	enabledMgr.output.AddRedactValues("ghp_secret_guidance_value_98765")
	capNotifier := &captureGuidanceNotifier{ch: make(chan notify.TaskCompletionEvent, 1)}
	enabledMgr.SetNotifier(capNotifier)
	enabledMgr.dispatchNotification(notify.TaskCompletionEvent{
		TaskID:           "rev-1",
		WorkflowGuidance: "Guidance with leaked ghp_secret_guidance_value_98765 token",
	})
	select {
	case got := <-capNotifier.ch:
		if strings.Contains(got.WorkflowGuidance, "ghp_secret_guidance_value_98765") || !strings.Contains(got.WorkflowGuidance, "[REDACTED]") {
			t.Fatalf("expected secret redacted from WorkflowGuidance, got %q", got.WorkflowGuidance)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for dispatched notification")
	}
}

func TestGitWorkflowGuidanceConfirmationModes(t *testing.T) {
	ctx := context.Background()

	// Default/unset mode falls back to owner_check.
	defaultMgr, _ := newTestManagerWithGuidanceMode(t, true, "")
	defer defaultMgr.Shutdown()
	if got := defaultMgr.WorkflowGuidanceConfirmationMode(); got != workflow.ConfirmationModeOwnerCheck {
		t.Fatalf("default WorkflowGuidanceConfirmationMode() = %q, want %q", got, workflow.ConfirmationModeOwnerCheck)
	}

	// auto_run manager emits auto_run policy on feature/ branch_create,
	// keeps design/ locked to owner_check, and omits confirmation policy on switch.
	autoMgr, proj := newTestManagerWithGuidanceMode(t, true, workflow.ConfirmationModeAutoRun)
	defer autoMgr.Shutdown()
	if got := autoMgr.WorkflowGuidanceConfirmationMode(); got != workflow.ConfirmationModeAutoRun {
		t.Fatalf("auto_run WorkflowGuidanceConfirmationMode() = %q, want %q", got, workflow.ConfirmationModeAutoRun)
	}
	repoDir := filepath.Join(autoMgr.guard.Root(), filepath.FromSlash(proj))
	initGitRepoForGuidanceTest(t, repoDir)

	res, err := autoMgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/auto-demo",
	})
	if err != nil {
		t.Fatalf("branch_create feature/auto-demo: %v", err)
	}
	wantFeatureAuto := workflow.FeatureBranchCreateGuidance + " " + workflow.ConfirmationPolicyAutoRun + " " + workflow.FeatureBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if res.ExitCode != 0 || res.WorkflowGuidance != wantFeatureAuto {
		t.Fatalf("feature/ auto_run branch_create mismatch:\ngot:  %q\nwant: %q", res.WorkflowGuidance, wantFeatureAuto)
	}

	for _, tc := range []struct {
		branch string
		want   string
	}{
		{"fix/auto-demo", workflow.FixBranchCreateGuidance + " " + workflow.ConfirmationPolicyAutoRun + " " + workflow.FixBranchSwitchGuidance + " Design docs: v0.6.0.md."},
		{"doc/auto-demo", workflow.DocBranchCreateGuidance + " " + workflow.ConfirmationPolicyAutoRun + " " + workflow.DocBranchSwitchGuidance},
		{"assets/auto-demo", workflow.AssetsBranchCreateGuidance + " " + workflow.ConfirmationPolicyAutoRun + " " + workflow.AssetsBranchSwitchGuidance},
	} {
		res, err = autoMgr.RunGitWorkflow(ctx, GitWorkflowRequest{
			Action:  "branch_create",
			Project: proj,
			WorkDir: proj,
			Branch:  tc.branch,
		})
		if err != nil {
			t.Fatalf("branch_create %s: %v", tc.branch, err)
		}
		if res.ExitCode != 0 || res.WorkflowGuidance != tc.want {
			t.Fatalf("%s auto_run branch_create mismatch:\ngot:  %q\nwant: %q", tc.branch, res.WorkflowGuidance, tc.want)
		}
		if strings.Contains(res.WorkflowGuidance, "confirm target") || strings.Contains(res.WorkflowGuidance, "before coding or editing files, pause") {
			t.Fatalf("%s auto_run branch_create leaked unconditional confirmation wording: %q", tc.branch, res.WorkflowGuidance)
		}
	}

	res, err = autoMgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "branch_create",
		Project: proj,
		WorkDir: proj,
		Branch:  "design/auto-lock",
	})
	if err != nil {
		t.Fatalf("branch_create design/auto-lock: %v", err)
	}
	wantDesignLocked := workflow.DesignBranchCreateGuidance + " " + workflow.DesignConfirmationPolicy + " " + workflow.DesignBranchSwitchGuidance + " Design docs: v0.6.0.md."
	if res.ExitCode != 0 || res.WorkflowGuidance != wantDesignLocked {
		t.Fatalf("design/ auto_run branch_create must stay locked to owner_check:\ngot:  %q\nwant: %q", res.WorkflowGuidance, wantDesignLocked)
	}

	res, err = autoMgr.RunGitWorkflow(ctx, GitWorkflowRequest{
		Action:  "switch",
		Project: proj,
		WorkDir: proj,
		Branch:  "feature/auto-demo",
	})
	if err != nil || res.ExitCode != 0 || strings.Contains(res.WorkflowGuidance, "Confirmation policy") {
		t.Fatalf("switch under auto_run should omit confirmation policy, err=%v exit=%d guidance=%q", err, res.ExitCode, res.WorkflowGuidance)
	}
}
