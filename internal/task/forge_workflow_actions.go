package task

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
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

func (m *Manager) workflowIssueView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_view requires positive issue_number")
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
		return nil, forgeCLIError(cli, fmt.Sprintf("issue_view #%d", req.IssueNumber), res)
	}
	return &ForgeWorkflowResult{
		Action:      "issue_view",
		Platform:    platform,
		Project:     project,
		IssueNumber: req.IssueNumber,
		CLIOutput:   strings.TrimSpace(res.Output),
		Truncated:   res.Truncated,
		LogPath:     res.LogPath,
		LogID:       res.LogID,
	}, nil
}

func (m *Manager) workflowIssueComment(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_comment requires positive issue_number")
	}
	body := strings.TrimSpace(req.Body)
	if body == "" {
		return nil, errcode.New(errcode.InvalidParams, "issue_comment requires non-empty body")
	}
	if strings.ContainsRune(body, 0) {
		return nil, errcode.New(errcode.InvalidParams, "issue_comment body cannot contain NUL bytes")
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
		return nil, forgeCLIError(cli, fmt.Sprintf("issue_comment #%d", req.IssueNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "issue_comment", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) validateIssueEditBody(ctx context.Context, project, resolvedDir, platform string, issueNumber int, body string) error {
	if strings.ContainsRune(body, 0) {
		return errcode.New(errcode.InvalidParams, "issue_edit body cannot contain NUL bytes")
	}
	//Why: Prevent issue_edit from forging, checking, unchecking, or removing standardized
	// checkpoints outside the evidence-verified check_item workflow.
	if hasStrayCheckpointLines(body) {
		return errcode.New(errcode.PolicyBlocked, "issue_edit body cannot contain checkpoint lines outside the bounded checkpoint section")
	}
	existingBody, fetchErr := m.fetchIssueBody(ctx, project, resolvedDir, platform, issueNumber)
	if fetchErr != nil {
		return fmt.Errorf("issue_edit failed to inspect existing issue #%d before body update: %w", issueNumber, fetchErr)
	}
	oldCPs := ParseIssueCheckpoints(existingBody)
	newCPs := ParseIssueCheckpoints(body)
	if !checkpointsEqual(oldCPs, newCPs) {
		return errcode.New(errcode.PolicyBlocked, "issue_edit cannot add, remove, or modify standardized checkpoints (use check_item with verified evidence instead)")
	}
	return nil
}

func normalizeIssueEditLabels(raw []string, field, platform string) ([]string, error) {
	var out []string
	for _, lbl := range raw {
		l := strings.TrimSpace(lbl)
		if l == "" {
			continue
		}
		if err := validateSafeSingleLineArg(l, field); err != nil {
			return nil, err
		}
		//Why: tea issues edit accepts comma-separated label lists; reject commas in individual
		// label names so one value cannot split into unintended extra labels on Gitea.
		if platform != ForgePlatformGitHub && strings.Contains(l, ",") {
			return nil, errcode.Newf(errcode.InvalidParams, "issue_edit %s %q cannot contain ',' on Gitea", field, l)
		}
		out = append(out, l)
	}
	return out, nil
}

func (m *Manager) workflowIssueEdit(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_edit requires positive issue_number")
	}
	title := strings.TrimSpace(req.Title)
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	ms := strings.TrimSpace(req.Milestone)
	if ms != "" && req.RemoveMilestone {
		return nil, errcode.New(errcode.InvalidParams, "issue_edit cannot specify both milestone and remove_milestone")
	}
	if err := validateSafeSingleLineArg(ms, "milestone"); err != nil {
		return nil, err
	}
	if req.RemoveMilestone && platform != ForgePlatformGitHub {
		return nil, errcode.New(errcode.InvalidParams, "issue_edit remove_milestone is not supported on Gitea repositories")
	}
	addLabels, err := normalizeIssueEditLabels(req.AddLabels, "add_label", platform)
	if err != nil {
		return nil, err
	}
	removeLabels, err := normalizeIssueEditLabels(req.RemoveLabels, "remove_label", platform)
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(req.Body)
	if body != "" {
		if err := m.validateIssueEditBody(ctx, project, resolvedDir, platform, req.IssueNumber, body); err != nil {
			return nil, err
		}
	}
	if title == "" && body == "" && ms == "" && !req.RemoveMilestone && len(addLabels) == 0 && len(removeLabels) == 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_edit requires at least one field to update (title, body, milestone, remove_milestone, add_labels, or remove_labels)")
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
		args = []string{"issue", "edit", num, "--repo", slug}
		if title != "" {
			args = append(args, "--title", title)
		}
		if body != "" {
			args = append(args, "--body", body)
		}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		if req.RemoveMilestone {
			args = append(args, "--remove-milestone")
		}
		for _, l := range addLabels {
			args = append(args, "--add-label", l)
		}
		for _, l := range removeLabels {
			args = append(args, "--remove-label", l)
		}
	} else {
		cli = "tea"
		args = []string{"issues", "edit", num, "--repo", slug}
		if title != "" {
			args = append(args, "--title", title)
		}
		if body != "" {
			args = append(args, "--description", body)
		}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		if len(addLabels) > 0 {
			args = append(args, "--add-labels", strings.Join(addLabels, ","))
		}
		if len(removeLabels) > 0 {
			args = append(args, "--remove-labels", strings.Join(removeLabels, ","))
		}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, fmt.Sprintf("issue_edit #%d", req.IssueNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "issue_edit", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowIssueReopen(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_reopen requires positive issue_number")
	}
	comment := strings.TrimSpace(req.Body)
	if strings.ContainsRune(comment, 0) {
		return nil, errcode.New(errcode.InvalidParams, "issue_reopen body cannot contain NUL bytes")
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
		args = []string{"issue", "reopen", num, "--repo", slug}
		if comment != "" {
			args = append(args, "--comment", comment)
		}
	} else {
		//Why: Fail closed instead of silently discarding comment on Gitea because
		// tea issues reopen does not support a --comment flag.
		if comment != "" {
			return nil, errcode.New(errcode.InvalidParams, "issue_reopen body comment is not supported on Gitea repositories")
		}
		cli = "tea"
		args = []string{"issues", "reopen", num, "--repo", slug}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, fmt.Sprintf("issue_reopen #%d", req.IssueNumber), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "issue_reopen", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowIssueClose(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.IssueNumber <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_close requires positive issue_number")
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	num := strconv.Itoa(req.IssueNumber)
	if req.DuplicateOf < 0 {
		return nil, errcode.New(errcode.InvalidParams, "issue_close duplicate_of cannot be negative")
	}
	if req.DuplicateOf > 0 && req.DuplicateOf == req.IssueNumber {
		return nil, errcode.New(errcode.InvalidParams, "issue_close duplicate_of cannot reference the same issue")
	}
	var cli string
	var args []string
	reason := strings.ToLower(strings.TrimSpace(req.Reason))
	comment := strings.TrimSpace(req.Body)
	if strings.ContainsRune(comment, 0) {
		return nil, errcode.New(errcode.InvalidParams, "issue_close body cannot contain NUL bytes")
	}
	if platform == ForgePlatformGitHub {
		cli = "gh"
		if reason == "duplicate" {
			// Why: Use GitHub REST PATCH via gh api because older gh CLI versions reject
			// --reason duplicate on `gh issue close`.
			owner, repo, _ := strings.Cut(slug, "/")
			args = []string{"api", fmt.Sprintf("repos/%s/%s/issues/%s", url.PathEscape(owner), url.PathEscape(repo), num), "-X", "PATCH", "-f", "state=closed", "-f", "state_reason=duplicate"}
			if req.DuplicateOf > 0 {
				dupLine := fmt.Sprintf("Duplicate of #%d", req.DuplicateOf)
				if comment == "" {
					comment = dupLine
				} else if !containsIssueRef(comment, req.DuplicateOf) {
					//Why: Boundary-aware match prevents #2150 from suppressing Duplicate of #215.
					comment = dupLine + "\n\n" + comment
				}
			}
		} else {
			if req.DuplicateOf > 0 {
				return nil, errcode.New(errcode.InvalidParams, "issue_close duplicate_of requires reason='duplicate'")
			}
			args = []string{"issue", "close", num, "--repo", slug}
			if reason != "" {
				if reason != "completed" && reason != "not planned" && reason != "not_planned" {
					return nil, errcode.Newf(errcode.InvalidParams, "invalid issue_close reason %q (must be 'completed', 'not planned', or 'duplicate')", req.Reason)
				}
				if reason == "not_planned" {
					reason = "not planned"
				}
				args = append(args, "--reason", reason)
			}
			if comment != "" {
				args = append(args, "--comment", comment)
				comment = ""
			}
		}
	} else {
		//Why: Fail closed instead of silently discarding reason/comment on Gitea
		// because tea issues close does not support --reason or --comment flags.
		if reason != "" {
			return nil, errcode.New(errcode.InvalidParams, "issue_close reason is not supported on Gitea repositories")
		}
		if req.DuplicateOf > 0 {
			return nil, errcode.New(errcode.InvalidParams, "issue_close duplicate_of is not supported on Gitea repositories")
		}
		if comment != "" {
			return nil, errcode.New(errcode.InvalidParams, "issue_close body comment is not supported on Gitea repositories")
		}
		cli = "tea"
		args = []string{"issues", "close", num, "--repo", slug}
		comment = ""
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, fmt.Sprintf("issue_close #%d", req.IssueNumber), res)
	}
	cliOutput := strings.TrimSpace(res.Output)
	logSource := res
	if platform == ForgePlatformGitHub && comment != "" {
		cArgs := []string{"issue", "comment", num, "--repo", slug, "--body", comment}
		cRes, cErr := m.execControlCLI(ctx, project, resolvedDir, cli, cArgs, 0, true, false)
		if cErr != nil {
			return nil, fmt.Errorf("issue #%d closed as duplicate, but posting comment failed (do not retry close; re-run issue_comment if needed): %w", req.IssueNumber, cErr)
		}
		if cRes.TimedOut {
			return nil, fmt.Errorf("%w: issue #%d closed as duplicate, but posting comment timed out (do not retry close; re-run issue_comment if needed)", errcode.New(errcode.ExecTimeout, "forge issue comment timed out"), req.IssueNumber)
		}
		if cRes.ExitCode != 0 {
			return nil, wrapErrCode(errcode.UpstreamError, "forge issue comment failed", fmt.Errorf("issue #%d closed as duplicate, but posting comment failed (exit %d; do not retry close; re-run issue_comment if needed): %s", req.IssueNumber, cRes.ExitCode, strings.TrimSpace(cRes.Output)))
		}
		if cOut := strings.TrimSpace(cRes.Output); cOut != "" {
			cliOutput = strings.TrimSpace(cliOutput + "\n" + cOut)
		}
		if cRes.Truncated || (!res.Truncated && cRes.LogID != "") {
			logSource = cRes
		}
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "issue_close", Platform: platform, Project: project, IssueNumber: req.IssueNumber, CLIOutput: cliOutput}, logSource), nil
}

func containsIssueRef(text string, issueNum int) bool {
	re := regexp.MustCompile(fmt.Sprintf(`(^|\D)#%d(\D|$)`, issueNum))
	return re.MatchString(text)
}

func (m *Manager) workflowRunList(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if platform != ForgePlatformGitHub {
		return nil, errcode.New(errcode.InvalidParams, "run_list is currently supported on GitHub repositories only")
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
		return nil, forgeCLIError("gh", "run_list", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "run_list", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowRunView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	if req.RunID <= 0 {
		return nil, errcode.New(errcode.InvalidParams, "run_view requires positive run_id")
	}
	if platform != ForgePlatformGitHub {
		return nil, errcode.New(errcode.InvalidParams, "run_view is currently supported on GitHub repositories only")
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
		return nil, forgeCLIError("gh", fmt.Sprintf("run_view %d", req.RunID), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "run_view", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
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
		return nil, forgeCLIError(cli, "release_list", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "release_list", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowReleaseView(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	tag := strings.TrimSpace(req.Tag)
	if tag == "" {
		return nil, errcode.New(errcode.InvalidParams, "release_view requires non-empty tag")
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
		return nil, errcode.New(errcode.InvalidParams, "release_view is currently supported on GitHub repositories only; use release_list for Gitea")
	}
	args := []string{"release", "view", validTag, "--repo", slug}
	res, err := m.execControlCLI(ctx, project, resolvedDir, "gh", args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError("gh", fmt.Sprintf("release_view %q", validTag), res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "release_view", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}

func (m *Manager) workflowAuthStatus(ctx context.Context, project, resolvedDir, platform string) (*ForgeWorkflowResult, error) {
	if platform != ForgePlatformGitHub {
		return nil, errcode.New(errcode.InvalidParams, "auth_status is currently supported on GitHub repositories only")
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
		return nil, forgeCLIError("gh", "auth_status", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{Action: "auth_status", Platform: platform, Project: project, CLIOutput: strings.TrimSpace(res.Output)}, res), nil
}
