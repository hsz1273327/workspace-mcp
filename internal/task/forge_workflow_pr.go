package task

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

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
				return wrapErrCode(errcode.PolicyBlocked, "repository git config blocked", err)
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
		return errcode.Newf(errcode.PolicyBlocked, "forge workflow PR gate blocked %q: PR must link an issue (e.g. 'Closes #<number>') or be on an exempt branch prefix", action)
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
		return errcode.Newf(errcode.PolicyBlocked, "forge workflow PR gate blocked %q for issue #%d: %s", action, issueNum, strings.Join(reasons, " | "))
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
		return nil, errcode.Newf(errcode.InvalidParams, "invalid pr_list state %q (must be open, closed, merged, or all)", req.State)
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
			return nil, errcode.New(errcode.InvalidParams, "pr_list base filter is not supported on Gitea repositories")
		}
		if strings.TrimSpace(req.Head) != "" {
			return nil, errcode.New(errcode.InvalidParams, "pr_list head filter is not supported on Gitea repositories")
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
		return nil, forgeCLIError(cli, "pr_list", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_list", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowPRView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "pr_view requires positive pr_number")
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
		return nil, forgeCLIError(cli, fmt.Sprintf("pr_view #%d", req.PRNumber), res)
	}
	return &ForgeWorkflowResult{
		Action:    "pr_view",
		Platform:  platform,
		Project:   project,
		PRNumber:  req.PRNumber,
		CLIOutput: strings.TrimSpace(res.Output),
		Truncated: res.Truncated,
		LogPath:   res.LogPath,
		LogID:     res.LogID,
	}, nil
}

func (m *Manager) workflowPRCreate(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	title := strings.TrimSpace(req.Title)
	if title == "" {
		return nil, errcode.New(errcode.InvalidParams, "pr_create requires non-empty title")
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	body := strings.TrimSpace(req.Body)
	if strings.ContainsRune(body, 0) {
		return nil, errcode.New(errcode.InvalidParams, "pr_create body cannot contain NUL bytes")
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
			return nil, errcode.New(errcode.InvalidParams, "pr_create draft is currently supported on GitHub repositories only")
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
					return nil, errcode.Newf(errcode.InvalidParams, "pr_create label %q cannot contain ',' on Gitea", l)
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
		return nil, forgeCLIError(cli, "pr_create", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_create", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowPRComment(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "pr_comment requires positive pr_number")
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		return nil, errcode.New(errcode.InvalidParams, "pr_comment requires non-empty body")
	}
	if strings.ContainsRune(body, 0) {
		return nil, errcode.New(errcode.InvalidParams, "pr_comment body cannot contain NUL bytes")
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
		return nil, forgeCLIError(cli, fmt.Sprintf("pr_comment #%d", req.PRNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_comment", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowPREdit(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "pr_edit requires positive pr_number")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.PRNumber)
	if platform != ForgePlatformGitHub {
		return nil, errcode.New(errcode.InvalidParams, "pr_edit is currently supported on GitHub repositories only")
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
			return nil, errcode.New(errcode.InvalidParams, "pr_edit body cannot contain NUL bytes")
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
		return nil, errcode.New(errcode.InvalidParams, "pr_edit requires at least one field to update (title, body, base, add_labels, or remove_labels)")
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError("gh", fmt.Sprintf("pr_edit #%d", req.PRNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_edit", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowPRReady(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "pr_ready requires positive pr_number")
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
		args = []string{"pr", "ready", num, "--repo", slug}
	} else {
		// Upstream gitea/tea added --ready to `tea pulls edit` in PR #1008 (v0.14.2+,
		// pinned at TEA_VERSION=v0.16.0 in Dockerfile); it marks a draft PR ready for
		// review by stripping any leading "WIP: " or "[WIP]" prefix.
		cli = "tea"
		args = []string{"pulls", "edit", "--repo", slug, "--ready", num}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, fmt.Sprintf("pr_ready #%d", req.PRNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_ready", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowPRMerge(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "pr_merge requires positive pr_number")
	}
	//Why: Default to non-destructive "merge" to match the MCP schema contract
	// (ForgeWorkflowInput.MergeMethod: "default merge; rebase is permanently unsupported").
	method := strings.ToLower(strings.TrimSpace(req.MergeMethod))
	if method == "" {
		method = "merge"
	}
	//Why: Permanently exclude rebase merge method to match the no-rebase history policy.
	if method == "rebase" {
		return nil, errcode.Newf(errcode.PolicyBlocked, "invalid merge_method %q (only 'merge' or 'squash' are supported; rebase is permanently unsupported)", req.MergeMethod)
	}
	if method != "merge" && method != "squash" {
		return nil, errcode.Newf(errcode.InvalidParams, "invalid merge_method %q (only 'merge' or 'squash' are supported; rebase is permanently unsupported)", req.MergeMethod)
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
			return nil, errcode.New(errcode.InvalidParams, "pr_merge delete_branch is currently supported on GitHub repositories only")
		}
		cli = "tea"
		args = []string{"pulls", "merge", num, "--repo", slug, "--style", method}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, fmt.Sprintf("pr_merge #%d", req.PRNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_merge", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowPRChecks(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.PRNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "pr_checks requires positive pr_number")
	}
	if platform != ForgePlatformGitHub {
		return nil, errcode.New(errcode.InvalidParams, "pr_checks is currently supported on GitHub repositories only")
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
		return nil, forgeCLIError("gh", fmt.Sprintf("pr_checks #%d", req.PRNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "pr_checks", Platform: platform, Project: project, PRNumber: req.PRNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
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
		return "", "", "", forgeCLIError(cli, fmt.Sprintf("fetch PR #%d metadata", prNumber), res)
	}
	if res.Truncated {
		//Why: Fail closed when PR metadata exceeds inline output cap so pr_merge cannot evaluate
		// truncated JSON or partial PR text against issue-closure and exempt-branch gates.
		return "", "", "", errcode.Newf(errcode.UpstreamError, "%s fetch PR #%d metadata output was truncated; refusing to evaluate incomplete PR metadata", cli, prNumber)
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
		return "", "", "", wrapErrCode(errcode.UpstreamError, "invalid forge PR metadata JSON", fmt.Errorf("%s fetch PR #%d metadata returned invalid JSON: %w", cli, prNumber, err))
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
