package task

import (
	"context"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func validateMilestoneDueOn(raw string) (string, error) {
	dueOn := strings.TrimSpace(raw)
	if dueOn == "" {
		return "", nil
	}
	if err := validateSafeSingleLineArg(dueOn, "due_on"); err != nil {
		return "", err
	}
	if _, err := time.Parse("2006-01-02", dueOn); err != nil {
		return "", errcode.Newf(errcode.InvalidParams, "invalid due_on %q (expected YYYY-MM-DD)", dueOn)
	}
	return dueOn, nil
}

func (m *Manager) workflowCreateMilestone(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	title := strings.TrimSpace(req.Title)
	desc := strings.TrimSpace(req.Description)
	if title == "" {
		return nil, errcode.New(errcode.InvalidParams, "create_milestone requires non-empty title")
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	if desc == "" {
		return nil, errcode.New(errcode.InvalidParams, "create_milestone requires non-empty description")
	}
	if strings.ContainsRune(desc, 0) {
		return nil, errcode.New(errcode.InvalidParams, "create_milestone description cannot contain NUL bytes")
	}
	dueOn, err := validateMilestoneDueOn(req.DueOn)
	if err != nil {
		return nil, err
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		owner, repo, err := splitOwnerRepo(project)
		if err != nil {
			return nil, err
		}
		cli = "gh"
		//Why: Escape owner and repo path segments so unusual workspace directory names
		// containing URL metacharacters (?, #, %, &) cannot alter the gh api endpoint path.
		args = []string{"api", fmt.Sprintf("repos/%s/%s/milestones", url.PathEscape(owner), url.PathEscape(repo)), "-X", "POST", "-f", "title=" + title, "-f", "description=" + desc}
		if dueOn != "" {
			args = append(args, "-f", "due_on="+dueOn+"T23:59:59Z")
		}
	} else {
		slug, err := m.forgeRepoSlug(project)
		if err != nil {
			return nil, err
		}
		cli = "tea"
		args = []string{"milestones", "create", "--repo", slug, "--title", title, "--description", desc}
		if dueOn != "" {
			args = append(args, "--deadline", dueOn)
		}
	}

	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, "create_milestone", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:    "create_milestone",
		Platform:  platform,
		Project:   project,
		CLIOutput: strings.TrimSpace(res.Output),
	}, res), nil
}

func (m *Manager) workflowMilestoneEdit(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	title := strings.TrimSpace(req.Title)
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	desc := strings.TrimSpace(req.Description)
	if strings.ContainsRune(desc, 0) {
		return nil, errcode.New(errcode.InvalidParams, "milestone_edit description cannot contain NUL bytes")
	}
	dueOn, err := validateMilestoneDueOn(req.DueOn)
	if err != nil {
		return nil, err
	}
	state := strings.ToLower(strings.TrimSpace(req.State))
	if state != "" && state != "open" && state != "closed" {
		return nil, errcode.Newf(errcode.InvalidParams, "invalid milestone_edit state %q (must be 'open' or 'closed')", req.State)
	}
	if title == "" && desc == "" && dueOn == "" && state == "" {
		return nil, errcode.New(errcode.InvalidParams, "milestone_edit requires at least one field to update (title, description, due_on, or state)")
	}

	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		if req.MilestoneNumber <= 0 {
			return nil, errcode.New(errcode.InvalidParams, "milestone_edit on GitHub requires positive milestone_number (use list_milestones to look up milestone number)")
		}
		owner, repo, err := splitOwnerRepo(project)
		if err != nil {
			return nil, err
		}
		cli = "gh"
		//Why: Escape owner/repo path segments and pass numeric milestone_number to GitHub REST PATCH.
		args = []string{"api", fmt.Sprintf("repos/%s/%s/milestones/%d", url.PathEscape(owner), url.PathEscape(repo), req.MilestoneNumber), "-X", "PATCH"}
		if title != "" {
			args = append(args, "-f", "title="+title)
		}
		if desc != "" {
			args = append(args, "-f", "description="+desc)
		}
		if dueOn != "" {
			args = append(args, "-f", "due_on="+dueOn+"T23:59:59Z")
		}
		if state != "" {
			args = append(args, "-f", "state="+state)
		}
	} else {
		//Why: Upstream gitea.dev/tea/cmd/milestones (CmdMilestonesClose/CmdMilestonesReopen)
		// accepts positional <milestone name> (title, not numeric ID) and has no field-edit
		// subcommand; fail closed rather than silently dropping field updates.
		if title != "" || desc != "" || dueOn != "" {
			return nil, errcode.New(errcode.InvalidParams, "milestone_edit on Gitea only supports state transitions ('open' or 'closed'); updating title, description, or due_on is not supported by tea CLI")
		}
		ms := strings.TrimSpace(req.Milestone)
		if ms == "" {
			return nil, errcode.New(errcode.InvalidParams, "milestone_edit on Gitea requires non-empty milestone title")
		}
		if err := validateSafeSingleLineArg(ms, "milestone"); err != nil {
			return nil, err
		}
		slug, err := m.forgeRepoSlug(project)
		if err != nil {
			return nil, err
		}
		cli = "tea"
		var subcmd string
		switch state {
		case "open":
			subcmd = "reopen"
		case "closed":
			subcmd = "close"
		default:
			return nil, errcode.Newf(errcode.InvalidParams, "invalid milestone_edit state %q (must be 'open' or 'closed')", req.State)
		}
		args = []string{"milestones", subcmd, "--repo", slug, ms}
	}

	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, "milestone_edit", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:          "milestone_edit",
		Platform:        platform,
		Project:         project,
		MilestoneNumber: req.MilestoneNumber,
		CLIOutput:       strings.TrimSpace(res.Output),
	}, res), nil
}

func (m *Manager) workflowMilestoneClose(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		if req.MilestoneNumber <= 0 {
			return nil, errcode.New(errcode.InvalidParams, "milestone_close on GitHub requires positive milestone_number (use list_milestones to look up milestone number)")
		}
		owner, repo, err := splitOwnerRepo(project)
		if err != nil {
			return nil, err
		}
		cli = "gh"
		args = []string{"api", fmt.Sprintf("repos/%s/%s/milestones/%s", url.PathEscape(owner), url.PathEscape(repo), strconv.Itoa(req.MilestoneNumber)), "-X", "PATCH", "-f", "state=closed"}
	} else {
		ms := strings.TrimSpace(req.Milestone)
		if ms == "" {
			return nil, errcode.New(errcode.InvalidParams, "milestone_close on Gitea requires non-empty milestone title")
		}
		if err := validateSafeSingleLineArg(ms, "milestone"); err != nil {
			return nil, err
		}
		slug, err := m.forgeRepoSlug(project)
		if err != nil {
			return nil, err
		}
		cli = "tea"
		//Why: Upstream gitea.dev/tea/cmd/milestones (CmdMilestonesClose) takes positional
		// <milestone name> (title), not a numeric milestone ID.
		args = []string{"milestones", "close", "--repo", slug, ms}
	}

	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, forgeCLIError(cli, "milestone_close", res)
	}
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:          "milestone_close",
		Platform:        platform,
		Project:         project,
		MilestoneNumber: req.MilestoneNumber,
		CLIOutput:       strings.TrimSpace(res.Output),
	}, res), nil
}
