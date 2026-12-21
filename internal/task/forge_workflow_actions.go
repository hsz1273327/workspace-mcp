package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// Why: Explicit --json field lists omit deprecated GitHub classic Projects fields
// (projectCards / projectItems) that older gh binaries (e.g. Debian bookworm gh 2.23)
// still query by default when running `gh issue view` or `gh pr view` without --json,
// which GitHub's GraphQL API now rejects after sunsetting Projects (classic).
// Unbounded thread arrays (comments / reviews) are also omitted by default—matching
// `gh issue view` / `gh pr view` without `--comments`—so routine views stay within
// execution.max_inline_output_bytes.
const (
	ghIssueViewJSONFields = "number,title,body,state,labels,milestone,url,assignees,author,createdAt,updatedAt"
	ghPRViewJSONFields    = "number,title,body,state,isDraft,url,baseRefName,headRefName,mergeable,mergeStateStatus,reviewDecision,labels,milestone,assignees,author,createdAt,updatedAt,mergedAt"
)

// IsForgeWorkflowReadOnlyAction reports whether a forge_workflow action is strictly
// read-only (safe for reviewer clients under RBAC).
func IsForgeWorkflowReadOnlyAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "list_milestones", "list_issues", "verify_gate",
		"pr_list", "pr_view", "pr_checks",
		"issue_view", "run_list", "run_view",
		"release_list", "release_view", "auth_status":
		return true
	default:
		return false
	}
}

func (m *Manager) forgeRepoSlug(project string) (string, error) {
	owner, repo, err := splitOwnerRepo(project)
	if err != nil {
		return "", err
	}
	return owner + "/" + repo, nil
}

// evaluateForgePRGateDirect enforces the issue-checkpoint PR gate directly from typed
// forge_workflow fields (no fragile CLI flag scraping).
// Why: pr_create runs with enforceCheckpoints=false so agents can open early or draft=true
// PRs while still requiring either an exempt branch prefix or a live linked issue (#N);
// pr_merge runs with enforceCheckpoints=true so all checkpoints and verified-evidence
// requirements are enforced fail-closed before merging.
func (m *Manager) evaluateForgePRGateDirect(ctx context.Context, repoRoot, resolvedDir, project, platform, action, title, body, prHeadBranch string, useLocalBranch, enforceCheckpoints bool) error {
	wf := m.controlPolicy.forgeWorkflow
	if !wf.PRGateEnabled {
		return nil
	}
	// Check branch exemption (e.g. doc/*).
	// Why: For pr_create we inspect the local working branch (after validating .git/config);
	// for pr_merge we MUST only inspect the live PR head branch from the forge so a caller
	// checked out on a local doc/* branch cannot bypass the gate when merging a non-exempt PR.
	if len(wf.ExemptPrefixes) > 0 {
		branch := strings.TrimSpace(prHeadBranch)
		if useLocalBranch {
			if err := security.ValidateRepoGitConfig(resolvedDir); err != nil {
				return err
			}
			cmdEnv := security.SetEnvPairs(m.output.FilterEnv(os.Environ()), security.SafeGitEnvPairs())
			if cur, err := gitCurrentBranch(ctx, repoRoot, resolvedDir, cmdEnv); err == nil {
				branch = strings.TrimSpace(cur)
			}
		}
		if branch != "" {
			for _, prefix := range wf.ExemptPrefixes {
				if p := strings.TrimSpace(prefix); p != "" && strings.HasPrefix(branch, p) {
					return nil
				}
			}
		}
	}
	issueNum := extractLinkedIssueNumber(body)
	if issueNum == 0 {
		issueNum = extractLinkedIssueNumber(title)
	}
	if issueNum == 0 {
		return fmt.Errorf("forge workflow PR gate blocked %q: PR must link an issue (e.g. 'Closes #<number>') or be on an exempt branch prefix", action)
	}
	issueBody, err := m.fetchIssueBody(ctx, project, resolvedDir, platform, issueNum)
	if err != nil {
		return fmt.Errorf("forge workflow PR gate failed to inspect issue #%d: %w", issueNum, err)
	}
	if !enforceCheckpoints {
		return nil
	}
	gate := m.evaluateWorkflowGate(project, issueNum, issueBody, wf.RequireVerifiedEvidence)
	if !gate.Passed {
		var reasons []string
		if len(gate.MissingItems) > 0 {
			reasons = append(reasons, "unchecked: "+strings.Join(gate.MissingItems, "; "))
		}
		if len(gate.MissingEvidence) > 0 {
			reasons = append(reasons, "missing evidence: "+strings.Join(gate.MissingEvidence, "; "))
		}
		return fmt.Errorf("forge workflow PR gate blocked %q for issue #%d: %s", action, issueNum, strings.Join(reasons, " | "))
	}
	return nil
}

func (m *Manager) workflowPRList(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	state := strings.ToLower(strings.TrimSpace(req.State))
	if state == "" {
		state = "open"
	}
	switch state {
	case "open", "closed", "merged", "all":
	default:
		return nil, fmt.Errorf("invalid pr_list state %q (must be open, closed, merged, or all)", req.State)
	}
	//Why: Reuse normalizeWorkflowListLimit so negative limits fail closed consistently across all list actions.
	limit, err := normalizeWorkflowListLimit(req.Limit)
	if err != nil {
		return nil, err
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"pr", "list", "--repo", slug, "--state", state, "--limit", strconv.Itoa(limit)}
		if base := strings.TrimSpace(req.Base); base != "" {
			validBase, bErr := validateGitBranchOrTagName(base, "base")
			if bErr != nil {
				return nil, bErr
			}
			args = append(args, "--base", validBase)
		}
		if head := strings.TrimSpace(req.Head); head != "" {
			validHead, hErr := validateGitBranchOrTagName(head, "head")
			if hErr != nil {
				return nil, hErr
			}
			args = append(args, "--head", validHead)
		}
	} else {
		//Why: Fail closed instead of silently ignoring caller-supplied branch filters
		// because tea pulls list does not support --base / --head filtering.
		if strings.TrimSpace(req.Base) != "" {
			return nil, errors.New("pr_list base filter is not supported on Gitea repositories")
		}
		if strings.TrimSpace(req.Head) != "" {
			return nil, errors.New("pr_list head filter is not supported on Gitea repositories")
		}
		cli = "tea"
		teaState := state
		if teaState == "merged" {
			teaState = "closed"
		}
		args = []string{"pulls", "list", "--repo", slug, "--state", teaState, "--limit", strconv.Itoa(limit)}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s pr_list failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "pr_list", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowPRView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errors.New("pr_view requires positive pr_number")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.PRNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"pr", "view", num, "--repo", slug, "--json", ghPRViewJSONFields}
	} else {
		cli = "tea"
		// Why: Match GitHub's JSON output mode and fetchPRMetadata so CLIOutput is platform-native JSON on both platforms.
		args = []string{"pulls", num, "--repo", slug, "--output", "json"}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s pr_view #%d failed (exit %d): %s", cli, req.PRNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{
		Action:    "pr_view",
		Platform:  platform,
		Project:   project,
		PRNumber:  req.PRNumber,
		CLIOutput: strings.TrimSpace(res.Output),
		Truncated: res.Truncated,
		LogPath:   res.LogPath,
	}, nil
}

func (m *Manager) workflowPRCreate(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, errors.New("pr_create requires non-empty title")
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	body := strings.TrimSpace(req.Body)
	if strings.ContainsRune(body, 0) {
		return nil, errors.New("pr_create body cannot contain NUL bytes")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	var validBase, validHead string
	if base := strings.TrimSpace(req.Base); base != "" {
		var bErr error
		validBase, bErr = validateGitBranchOrTagName(base, "base")
		if bErr != nil {
			return nil, bErr
		}
	}
	if head := strings.TrimSpace(req.Head); head != "" {
		var hErr error
		validHead, hErr = validateGitBranchOrTagName(head, "head")
		if hErr != nil {
			return nil, hErr
		}
	}
	//Why: Pass explicit req.Head into the PR gate so a caller cannot sit on a local exempt
	// branch (e.g. doc/x) while opening a PR from a non-exempt head branch without an issue link.
	if err := m.evaluateForgePRGateDirect(ctx, repoRoot, resolvedDir, project, platform, "pr_create", title, body, validHead, validHead == "", false); err != nil {
		return nil, err
	}

	var cleanLabels []string
	for _, lbl := range req.Labels {
		l := strings.TrimSpace(lbl)
		if l == "" {
			continue
		}
		if err := validateSafeSingleLineArg(l, "label"); err != nil {
			return nil, err
		}
		cleanLabels = append(cleanLabels, l)
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"pr", "create", "--repo", slug, "--title", title, "--body", body}
		if validBase != "" {
			args = append(args, "--base", validBase)
		}
		if validHead != "" {
			args = append(args, "--head", validHead)
		}
		if req.Draft {
			args = append(args, "--draft")
		}
		for _, l := range cleanLabels {
			args = append(args, "--label", l)
		}
	} else {
		//Why: Fail explicitly instead of silently dropping documented pr_create options
		// that the Gitea tea CLI does not support (--draft).
		if req.Draft {
			return nil, errors.New("pr_create draft is currently supported on GitHub repositories only")
		}
		cli = "tea"
		args = []string{"pulls", "create", "--repo", slug, "--title", title, "--description", body}
		if validBase != "" {
			args = append(args, "--base", validBase)
		}
		if validHead != "" {
			args = append(args, "--head", validHead)
		}
		if len(cleanLabels) > 0 {
			for _, l := range cleanLabels {
				if strings.Contains(l, ",") {
					return nil, fmt.Errorf("pr_create label %q cannot contain ',' on Gitea", l)
				}
			}
			args = append(args, "--labels", strings.Join(cleanLabels, ","))
		}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s pr_create failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "pr_create", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowPRComment(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errors.New("pr_comment requires positive pr_number")
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		return nil, errors.New("pr_comment requires non-empty body")
	}
	if strings.ContainsRune(body, 0) {
		return nil, errors.New("pr_comment body cannot contain NUL bytes")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.PRNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"pr", "comment", num, "--repo", slug, "--body", body}
	} else {
		cli = "tea"
		//Why: Place all flags before "--" so a comment body starting with '-' or '--'
		// cannot be parsed as a Cobra/pflag CLI option by tea.
		args = []string{"comment", "--repo", slug, "--", num, body}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s pr_comment #%d failed (exit %d): %s", cli, req.PRNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "pr_comment", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowPREdit(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errors.New("pr_edit requires positive pr_number")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.PRNumber)
	if platform != ForgePlatformGitHub {
		return nil, errors.New("pr_edit is currently supported on GitHub repositories only")
	}
	args := []string{"pr", "edit", num, "--repo", slug}
	changed := false
	if title := strings.TrimSpace(req.Title); title != "" {
		if err := validateSafeSingleLineArg(title, "title"); err != nil {
			return nil, err
		}
		args = append(args, "--title", title)
		changed = true
	}
	if body := strings.TrimSpace(req.Body); body != "" {
		if strings.ContainsRune(body, 0) {
			return nil, errors.New("pr_edit body cannot contain NUL bytes")
		}
		args = append(args, "--body", body)
		changed = true
	}
	if base := strings.TrimSpace(req.Base); base != "" {
		validBase, bErr := validateGitBranchOrTagName(base, "base")
		if bErr != nil {
			return nil, bErr
		}
		args = append(args, "--base", validBase)
		changed = true
	}
	for _, lbl := range req.AddLabels {
		l := strings.TrimSpace(lbl)
		if l == "" {
			continue
		}
		if err := validateSafeSingleLineArg(l, "add_label"); err != nil {
			return nil, err
		}
		args = append(args, "--add-label", l)
		changed = true
	}
	for _, lbl := range req.RemoveLabels {
		l := strings.TrimSpace(lbl)
		if l == "" {
			continue
		}
		if err := validateSafeSingleLineArg(l, "remove_label"); err != nil {
			return nil, err
		}
		args = append(args, "--remove-label", l)
		changed = true
	}
	if !changed {
		return nil, errors.New("pr_edit requires at least one field to update (title, body, base, add_labels, or remove_labels)")
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("gh pr_edit #%d failed (exit %d): %s", req.PRNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "pr_edit", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowPRMerge(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errors.New("pr_merge requires positive pr_number")
	}
	//Why: Default to non-destructive "merge" to match the MCP schema contract
	// (ForgeWorkflowInput.MergeMethod: "default merge; rebase is permanently unsupported").
	method := strings.ToLower(strings.TrimSpace(req.MergeMethod))
	if method == "" {
		method = "merge"
	}
	//Why: Permanently exclude rebase merge method to match the no-rebase history policy.
	if method != "merge" && method != "squash" {
		return nil, fmt.Errorf("invalid merge_method %q (only 'merge' or 'squash' are supported; rebase is permanently unsupported)", req.MergeMethod)
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	if m.controlPolicy.forgeWorkflow.PRGateEnabled {
		//Why: Derive PR title/body strictly from live forge metadata—never trust caller-supplied
		// req.Title/req.Body, which could spoof a 'Closes #N' link on an unrelated PR.
		prTitle, prBody, prHead, vErr := m.fetchPRMetadata(ctx, project, resolvedDir, platform, req.PRNumber)
		if vErr != nil {
			return nil, fmt.Errorf("forge workflow PR gate failed to inspect PR #%d: %w", req.PRNumber, vErr)
		}
		if gErr := m.evaluateForgePRGateDirect(ctx, repoRoot, resolvedDir, project, platform, "pr_merge", prTitle, prBody, prHead, false, true); gErr != nil {
			return nil, gErr
		}
	}
	num := strconv.Itoa(req.PRNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"pr", "merge", num, "--repo", slug, "--" + method}
		if req.DeleteBranch {
			args = append(args, "--delete-branch")
		}
	} else {
		//Why: Fail explicitly instead of silently ignoring delete_branch on Gitea,
		// because tea pulls merge does not expose a branch-deletion flag.
		if req.DeleteBranch {
			return nil, errors.New("pr_merge delete_branch is currently supported on GitHub repositories only")
		}
		cli = "tea"
		args = []string{"pulls", "merge", num, "--repo", slug, "--style", method}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s pr_merge #%d failed (exit %d): %s", cli, req.PRNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "pr_merge", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowPRChecks(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errors.New("pr_checks requires positive pr_number")
	}
	if platform != ForgePlatformGitHub {
		return nil, errors.New("pr_checks is currently supported on GitHub repositories only")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	args := []string{"pr", "checks", strconv.Itoa(req.PRNumber), "--repo", slug}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	//Why: gh pr checks uses exit code 0 (passing), 1 (failing checks), and 8 (pending checks);
	// any other non-zero exit (e.g. exit 4 auth/network failure) must fail closed as an error.
	if res.ExitCode != 0 && res.ExitCode != 1 && res.ExitCode != 8 {
		return nil, fmt.Errorf("gh pr_checks #%d failed (exit %d): %s", req.PRNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "pr_checks", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowIssueView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errors.New("issue_view requires positive issue_number")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.IssueNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "view", num, "--repo", slug, "--json", ghIssueViewJSONFields}
	} else {
		cli = "tea"
		// Why: Match GitHub's JSON output mode and fetchIssueBody so CLIOutput is platform-native JSON on both platforms.
		args = []string{"issues", num, "--repo", slug, "--output", "json"}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s issue_view #%d failed (exit %d): %s", cli, req.IssueNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{
		Action:      "issue_view",
		Platform:    platform,
		Project:     project,
		IssueNumber: req.IssueNumber,
		CLIOutput:   strings.TrimSpace(res.Output),
		Truncated:   res.Truncated,
		LogPath:     res.LogPath,
	}, nil
}

func (m *Manager) workflowIssueComment(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errors.New("issue_comment requires positive issue_number")
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		return nil, errors.New("issue_comment requires non-empty body")
	}
	if strings.ContainsRune(body, 0) {
		return nil, errors.New("issue_comment body cannot contain NUL bytes")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.IssueNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "comment", num, "--repo", slug, "--body", body}
	} else {
		cli = "tea"
		//Why: Place all flags before "--" so a comment body starting with '-' or '--'
		// cannot be parsed as a Cobra/pflag CLI option by tea.
		args = []string{"comment", "--repo", slug, "--", num, body}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s issue_comment #%d failed (exit %d): %s", cli, req.IssueNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "issue_comment", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowIssueEdit(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errors.New("issue_edit requires positive issue_number")
	}
	if platform != ForgePlatformGitHub {
		return nil, errors.New("issue_edit is currently supported on GitHub repositories only")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	args := []string{"issue", "edit", strconv.Itoa(req.IssueNumber), "--repo", slug}
	changed := false
	if title := strings.TrimSpace(req.Title); title != "" {
		if err := validateSafeSingleLineArg(title, "title"); err != nil {
			return nil, err
		}
		args = append(args, "--title", title)
		changed = true
	}
	if body := strings.TrimSpace(req.Body); body != "" {
		if strings.ContainsRune(body, 0) {
			return nil, errors.New("issue_edit body cannot contain NUL bytes")
		}
		//Why: Prevent issue_edit from forging, checking, unchecking, or removing standardized
		// checkpoints outside the evidence-verified check_item workflow.
		if hasStrayCheckpointLines(body) {
			return nil, errors.New("issue_edit body cannot contain checkpoint lines outside the bounded checkpoint section")
		}
		existingBody, fetchErr := m.fetchIssueBody(ctx, project, resolvedDir, platform, req.IssueNumber)
		if fetchErr != nil {
			return nil, fmt.Errorf("issue_edit failed to inspect existing issue #%d before body update: %w", req.IssueNumber, fetchErr)
		}
		oldCPs := ParseIssueCheckpoints(existingBody)
		newCPs := ParseIssueCheckpoints(body)
		if !checkpointsEqual(oldCPs, newCPs) {
			return nil, errors.New("issue_edit cannot add, remove, or modify standardized checkpoints (use check_item with verified evidence instead)")
		}
		args = append(args, "--body", body)
		changed = true
	}
	if ms := strings.TrimSpace(req.Milestone); ms != "" {
		if err := validateSafeSingleLineArg(ms, "milestone"); err != nil {
			return nil, err
		}
		args = append(args, "--milestone", ms)
		changed = true
	}
	for _, lbl := range req.AddLabels {
		l := strings.TrimSpace(lbl)
		if l == "" {
			continue
		}
		if err := validateSafeSingleLineArg(l, "add_label"); err != nil {
			return nil, err
		}
		args = append(args, "--add-label", l)
		changed = true
	}
	for _, lbl := range req.RemoveLabels {
		l := strings.TrimSpace(lbl)
		if l == "" {
			continue
		}
		if err := validateSafeSingleLineArg(l, "remove_label"); err != nil {
			return nil, err
		}
		args = append(args, "--remove-label", l)
		changed = true
	}
	if !changed {
		return nil, errors.New("issue_edit requires at least one field to update (title, body, milestone, add_labels, or remove_labels)")
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("gh issue_edit #%d failed (exit %d): %s", req.IssueNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "issue_edit", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowIssueClose(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errors.New("issue_close requires positive issue_number")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.IssueNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "close", num, "--repo", slug}
		if reason := strings.ToLower(strings.TrimSpace(req.Reason)); reason != "" {
			if reason != "completed" && reason != "not planned" && reason != "not_planned" {
				return nil, fmt.Errorf("invalid issue_close reason %q (must be 'completed' or 'not planned')", req.Reason)
			}
			if reason == "not_planned" {
				reason = "not planned"
			}
			args = append(args, "--reason", reason)
		}
		if comment := strings.TrimSpace(req.Body); comment != "" {
			if strings.ContainsRune(comment, 0) {
				return nil, errors.New("issue_close body cannot contain NUL bytes")
			}
			args = append(args, "--comment", comment)
		}
	} else {
		//Why: Fail closed instead of silently discarding reason/comment on Gitea
		// because tea issues close does not support --reason or --comment flags.
		if strings.TrimSpace(req.Reason) != "" {
			return nil, errors.New("issue_close reason is not supported on Gitea repositories")
		}
		if strings.TrimSpace(req.Body) != "" {
			return nil, errors.New("issue_close body comment is not supported on Gitea repositories")
		}
		cli = "tea"
		args = []string{"issues", "close", num, "--repo", slug}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s issue_close #%d failed (exit %d): %s", cli, req.IssueNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "issue_close", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowRunList(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if platform != ForgePlatformGitHub {
		return nil, errors.New("run_list is currently supported on GitHub repositories only")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	limit, err := normalizeWorkflowListLimit(req.Limit)
	if err != nil {
		return nil, err
	}
	args := []string{"run", "list", "--repo", slug, "--limit", strconv.Itoa(limit)}
	if branch := strings.TrimSpace(req.Branch); branch != "" {
		validBranch, bErr := validateGitBranchOrTagName(branch, "branch")
		if bErr != nil {
			return nil, bErr
		}
		args = append(args, "--branch", validBranch)
	}
	if wf := strings.TrimSpace(req.Workflow); wf != "" {
		if err := validateSafeSingleLineArg(wf, "workflow"); err != nil {
			return nil, err
		}
		args = append(args, "--workflow", wf)
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("gh run_list failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "run_list", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowRunView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.RunID <= 0 {
		return nil, errors.New("run_view requires positive run_id")
	}
	if platform != ForgePlatformGitHub {
		return nil, errors.New("run_view is currently supported on GitHub repositories only")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	args := []string{"run", "view", strconv.FormatInt(req.RunID, 10), "--repo", slug}
	if req.LogFailed {
		args = append(args, "--log-failed")
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("gh run_view %d failed (exit %d): %s", req.RunID, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "run_view", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowReleaseList(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	limit, err := normalizeWorkflowListLimit(req.Limit)
	if err != nil {
		return nil, err
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"release", "list", "--repo", slug, "--limit", strconv.Itoa(limit)}
	} else {
		cli = "tea"
		args = []string{"releases", "list", "--repo", slug, "--limit", strconv.Itoa(limit)}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s release_list failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "release_list", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowReleaseView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		return nil, errors.New("release_view requires non-empty tag")
	}
	validTag, err := validateGitBranchOrTagName(tag, "tag")
	if err != nil {
		return nil, err
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	if platform != ForgePlatformGitHub {
		return nil, errors.New("release_view is currently supported on GitHub repositories only; use release_list for Gitea")
	}
	args := []string{"release", "view", validTag, "--repo", slug}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("gh release_view %q failed (exit %d): %s", validTag, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "release_view", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) workflowAuthStatus(ctx context.Context, project, resolvedDir, platform string) (*ForgeWorkflowResult, error) {
	if platform != ForgePlatformGitHub {
		return nil, errors.New("auth_status is currently supported on GitHub repositories only")
	}
	host := extractHostFromProjectID(project)
	args := []string{"auth", "status"}
	if host != "" {
		args = append(args, "--hostname", host)
	}
	//Why: Never pass --show-token (-t) so control-plane tokens are never printed.
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	//Why: gh auth status returns exit 0 when authenticated and exit 1 when unauthenticated;
	// any other non-zero exit (e.g. CLI/config/network error) must surface as an error.
	if res.ExitCode != 0 && res.ExitCode != 1 {
		return nil, fmt.Errorf("gh auth_status failed (exit %d): %s", res.ExitCode, strings.TrimSpace(res.Output))
	}
	return &ForgeWorkflowResult{Action: "auth_status", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, nil
}

func (m *Manager) fetchPRMetadata(ctx context.Context, project, resolvedDir, platform string, prNumber int) (string, string, string, error) {
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return "", "", "", err
	}
	num := strconv.Itoa(prNumber)
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"pr", "view", num, "--repo", slug, "--json", "title,body,headRefName"}
	} else {
		cli = "tea"
		args = []string{"pulls", num, "--repo", slug, "--output", "json"}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return "", "", "", err
	}
	if res.ExitCode != 0 {
		return "", "", "", fmt.Errorf("%s fetch PR #%d metadata failed (exit %d): %s", cli, prNumber, res.ExitCode, strings.TrimSpace(res.Output))
	}
	if res.Truncated {
		//Why: Fail closed when PR metadata exceeds inline output cap so pr_merge cannot evaluate
		// truncated JSON or partial PR text against issue-closure and exempt-branch gates.
		return "", "", "", fmt.Errorf("%s fetch PR #%d metadata output was truncated; refusing to evaluate incomplete PR metadata", cli, prNumber)
	}
	var payload struct {
		Title       string          `json:"title"`
		Body        string          `json:"body"`
		Description string          `json:"description"`
		HeadRefName string          `json:"headRefName"`
		Head        json.RawMessage `json:"head"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Output)), &payload); err != nil {
		//Why: Fail closed on unparseable CLI output instead of falling back to raw text as the PR body,
		// preventing CLI warning noise or malformed payloads from bypassing exempt-branch or issue-linkage checks.
		return "", "", "", fmt.Errorf("%s fetch PR #%d metadata returned invalid JSON: %w", cli, prNumber, err)
	}
	body := payload.Body
	if body == "" {
		body = payload.Description
	}
	headBranch := strings.TrimSpace(payload.HeadRefName)
	if headBranch == "" && len(payload.Head) > 0 {
		var headStr string
		if err := json.Unmarshal(payload.Head, &headStr); err == nil {
			headBranch = strings.TrimSpace(headStr)
		} else {
			var headObj struct {
				Ref  string `json:"ref"`
				Name string `json:"name"`
			}
			if err := json.Unmarshal(payload.Head, &headObj); err == nil {
				headBranch = strings.TrimSpace(headObj.Ref)
				if headBranch == "" {
					headBranch = strings.TrimSpace(headObj.Name)
				}
			}
		}
	}
	return payload.Title, body, headBranch, nil
}
