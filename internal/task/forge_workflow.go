package task

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	ForgePlatformGitHub = "github"
	ForgePlatformGitea  = "gitea"

	EvidenceSourceControlPlane = "control_plane"
	EvidenceSourceExternal     = "external"

	defaultWorkflowTemplateDir = ".workspace-mcp/templates"
	maxWorkflowTemplateBytes   = 64 * 1024

	defaultWorkflowListLimit = 30
	maxWorkflowListLimit     = 100
)

// ForgeWorkflowPolicy configures the forge_workflow engine and PR gate.
type ForgeWorkflowPolicy struct {
	PRGateEnabled           bool
	RequireVerifiedEvidence bool
	ExemptPrefixes          []string
	TemplateDir             string
}

// WorkflowCheckpointInput defines one structured checkpoint item for create_issue.
type WorkflowCheckpointInput struct {
	Kind string `json:"kind"` // research, dev, test, docs, review
	Text string `json:"text"`
}

// ReleaseNotesLang holds the 4 standardized release note sections for one language.
type ReleaseNotesLang struct {
	BehaviorChanges []string `json:"behavior_changes,omitempty"`
	NewFeatures     []string `json:"new_features,omitempty"`
	BugFixes        []string `json:"bug_fixes,omitempty"`
	Improvements    []string `json:"improvements,omitempty"`
}

// ForgeWorkflowRequest is the unified request for Manager.RunForgeWorkflow.
type ForgeWorkflowRequest struct {
	Action   string
	WorkDir  string
	Project  string
	Platform string // optional: "github" | "gitea" (auto-detected if empty)

	// create_milestone / create_issue / create_release
	Title       string
	Description string
	DueOn       string // YYYY-MM-DD (milestone)

	// list_milestones / list_issues
	State string // optional: "open" | "closed" | "all" (default "open")
	Limit int    // optional: max items returned (default 30, max 100)

	// create_issue
	Background  string
	Scope       string
	Invariants  string
	Checkpoints []WorkflowCheckpointInput
	Milestone   string
	Labels      []string

	// check_item / verify_gate
	IssueNumber    int
	ItemIndex      int    // 1-based checkpoint index
	ItemMatch      string // substring match if ItemIndex == 0
	EvidenceID     string
	Note           string
	EvidenceSource string // optional: "control_plane" (default) | "external"

	// create_release / release_view
	Tag        string
	Target     string
	Draft      bool
	Prerelease bool
	DryRun     bool
	ZH         *ReleaseNotesLang
	EN         *ReleaseNotesLang

	// PR / Issue / CI Run structured actions
	PRNumber     int
	Body         string
	Base         string
	Head         string
	AddLabels    []string
	RemoveLabels []string
	MergeMethod  string // "merge" | "squash" (rebase permanently unsupported)
	DeleteBranch bool
	Reason       string // issue_close reason: completed | not_planned | duplicate
	DuplicateOf  int    // issue_close canonical issue number (GitHub, reason=duplicate only)
	Branch       string // run_list branch filter
	Workflow     string // run_list workflow filter
	RunID        int64  // run_view run ID
	LogFailed    bool   // run_view --log-failed
}

// ForgeMilestoneItem is a normalized compact milestone summary returned by list_milestones.
type ForgeMilestoneItem struct {
	Number       int    `json:"number,omitempty"`
	Title        string `json:"title"`
	State        string `json:"state,omitempty"`
	DueOn        string `json:"due_on,omitempty"`
	OpenIssues   int    `json:"open_issues"`
	ClosedIssues int    `json:"closed_issues"`
	Description  string `json:"description,omitempty"`
}

// ForgeIssueItem is a normalized compact issue summary returned by list_issues.
type ForgeIssueItem struct {
	Number    int      `json:"number"`
	Title     string   `json:"title"`
	State     string   `json:"state,omitempty"`
	Milestone string   `json:"milestone,omitempty"`
	Labels    []string `json:"labels,omitempty"`
	URL       string   `json:"url,omitempty"`
}

// ForgeWorkflowResult is returned by Manager.RunForgeWorkflow.
type ForgeWorkflowResult struct {
	Action           string                `json:"action"`
	Platform         string                `json:"platform"`
	Project          string                `json:"project"`
	DryRun           bool                  `json:"dry_run,omitempty"`
	RenderedBody     string                `json:"rendered_body,omitempty"`
	CLIOutput        string                `json:"cli_output,omitempty"`
	Truncated        bool                  `json:"truncated,omitempty"`
	LogPath          string                `json:"log_path,omitempty"`
	LogID            string                `json:"log_id,omitempty"`
	IssueNumber      int                   `json:"issue_number,omitempty"`
	PRNumber         int                   `json:"pr_number,omitempty"`
	VerifiedEvidence string                `json:"verified_evidence,omitempty"`
	EvidenceSource   string                `json:"evidence_source,omitempty"`
	Gate             *WorkflowGateResult   `json:"gate,omitempty"`
	Milestones       *[]ForgeMilestoneItem `json:"milestones,omitempty"`
	Issues           *[]ForgeIssueItem     `json:"issues,omitempty"`
}

func applySyncLogFields(dst *ForgeWorkflowResult, res *SyncResult) *ForgeWorkflowResult {
	if dst == nil || res == nil {
		return dst
	}
	dst.Truncated = res.Truncated
	dst.LogPath = res.LogPath
	dst.LogID = res.LogID
	return dst
}

// WorkflowCheckpointState represents a parsed checkpoint line from an Issue body.
type WorkflowCheckpointState struct {
	Index          int    `json:"index"`
	Kind           string `json:"kind"`
	Checked        bool   `json:"checked"`
	Text           string `json:"text"`
	Evidence       string `json:"evidence,omitempty"`
	EvidenceSource string `json:"evidence_source,omitempty"`
}

// WorkflowGateResult reports checkpoint completion and evidence verification for an Issue.
type WorkflowGateResult struct {
	Passed           bool                      `json:"passed"`
	IssueNumber      int                       `json:"issue_number"`
	TotalItems       int                       `json:"total_items"`
	CompletedItems   int                       `json:"completed_items"`
	MissingItems     []string                  `json:"missing_items,omitempty"`
	MissingEvidence  []string                  `json:"missing_evidence,omitempty"`
	ExternalEvidence []string                  `json:"external_evidence,omitempty"`
	Checkpoints      []WorkflowCheckpointState `json:"checkpoints,omitempty"`
}

var (
	validCheckpointKinds = map[string]struct{}{
		"research": {},
		"dev":      {},
		"test":     {},
		"docs":     {},
		"review":   {},
	}
	checkpointLineRe = regexp.MustCompile(`^-\s*\[([ xX])\]\s*\[([a-zA-Z]+)\]\s*(.+)$`)
	issueLinkRe      = regexp.MustCompile(`(?i)\b(?:closes|fixes|resolves)\s+#(\d+)\b`)
	semverTagRe      = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
)

// RunForgeWorkflow executes a unified template-enforced workflow action over gh (GitHub) or tea (Gitea).
func (m *Manager) RunForgeWorkflow(ctx context.Context, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	resolvedDir, err := m.guard.ResolveDir(req.WorkDir)
	if err != nil {
		return nil, err
	}
	project, err := m.resolveCanonicalProject(req.Project, req.WorkDir, resolvedDir)
	if err != nil {
		return nil, err
	}
	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))
	platform, err := m.detectForgePlatform(project, req.Platform)
	if err != nil {
		return nil, err
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "list_milestones":
		return m.workflowListMilestones(ctx, project, resolvedDir, platform, req)
	case "list_issues":
		return m.workflowListIssues(ctx, project, resolvedDir, platform, req)
	case "create_milestone":
		return m.workflowCreateMilestone(ctx, project, resolvedDir, platform, req)
	case "create_issue":
		return m.workflowCreateIssue(ctx, project, repoRoot, resolvedDir, platform, req)
	case "check_item":
		return m.workflowCheckItem(ctx, project, repoRoot, resolvedDir, platform, req)
	case "verify_gate":
		return m.workflowVerifyGate(ctx, project, resolvedDir, platform, req)
	case "create_release":
		return m.workflowCreateRelease(ctx, project, resolvedDir, platform, req)
	case "pr_list":
		return m.workflowPRList(ctx, project, resolvedDir, platform, req)
	case "pr_view":
		return m.workflowPRView(ctx, project, resolvedDir, platform, req)
	case "pr_create":
		return m.workflowPRCreate(ctx, project, repoRoot, resolvedDir, platform, req)
	case "pr_comment":
		return m.workflowPRComment(ctx, project, resolvedDir, platform, req)
	case "pr_edit":
		return m.workflowPREdit(ctx, project, resolvedDir, platform, req)
	case "pr_merge":
		return m.workflowPRMerge(ctx, project, repoRoot, resolvedDir, platform, req)
	case "pr_checks":
		return m.workflowPRChecks(ctx, project, resolvedDir, platform, req)
	case "issue_view":
		return m.workflowIssueView(ctx, project, resolvedDir, platform, req)
	case "issue_comment":
		return m.workflowIssueComment(ctx, project, resolvedDir, platform, req)
	case "issue_edit":
		return m.workflowIssueEdit(ctx, project, resolvedDir, platform, req)
	case "issue_close":
		return m.workflowIssueClose(ctx, project, resolvedDir, platform, req)
	case "run_list":
		return m.workflowRunList(ctx, project, resolvedDir, platform, req)
	case "run_view":
		return m.workflowRunView(ctx, project, resolvedDir, platform, req)
	case "release_list":
		return m.workflowReleaseList(ctx, project, resolvedDir, platform, req)
	case "release_view":
		return m.workflowReleaseView(ctx, project, resolvedDir, platform, req)
	case "auth_status":
		return m.workflowAuthStatus(ctx, project, resolvedDir, platform)
	default:
		return nil, fmt.Errorf("invalid forge_workflow action %q", req.Action)
	}
}

func splitForgeHostPort(raw string) (host, port string, hasPort bool) {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return "", "", false
	}
	if hostOnly, p, err := net.SplitHostPort(h); err == nil {
		return strings.Trim(hostOnly, "[]"), strings.TrimSpace(p), strings.TrimSpace(p) != ""
	}
	return strings.Trim(h, "[]"), "", false
}

func normalizeForgeHost(raw string) string {
	host, _, _ := splitForgeHostPort(raw)
	return host
}

// forgeHostMatches compares a canonical project host against a configured forge host.
// Why: Canonical clone project IDs are usually port-less, so a port-less project host
// may match a configured host:port; however, whenever the project host specifies an explicit
// port, require exact configured host:port equality so a port-less configured host never
// wildcard-matches distinct services on different ports.
func forgeHostMatches(projectHost, configuredHost string) bool {
	pHost, pPort, pHasPort := splitForgeHostPort(projectHost)
	cHost, cPort, cHasPort := splitForgeHostPort(configuredHost)
	if pHost == "" || cHost == "" || pHost != cHost {
		return false
	}
	if pHasPort {
		return cHasPort && pPort == cPort
	}
	return true
}

func (m *Manager) detectForgePlatform(project, explicit string) (string, error) {
	rawHost := strings.TrimSpace(extractHostFromProjectID(project))
	host := normalizeForgeHost(rawHost)
	inferred := ForgePlatformGitea
	creds := m.controlCredentials()
	if host == "" || host == "github.com" || strings.HasSuffix(host, ".github.com") {
		inferred = ForgePlatformGitHub
	} else if creds != nil && creds.ghHost != "" && forgeHostMatches(rawHost, creds.ghHost) {
		inferred = ForgePlatformGitHub
	}
	//Why: Client-supplied platform overrides must never redirect a project on one forge host
	// (e.g. gitea.example.com/org/repo) to another forge's control-plane credentials (github.com/org/repo).
	if p := strings.ToLower(strings.TrimSpace(explicit)); p != "" {
		switch p {
		case ForgePlatformGitHub, ForgePlatformGitea:
			if p != inferred {
				return "", fmt.Errorf("platform override %q conflicts with canonical project host %q (expected %q)", explicit, rawHost, inferred)
			}
		default:
			return "", fmt.Errorf("invalid platform %q (must be github or gitea)", explicit)
		}
	}
	//Why: Enforce strict host scoping against configured control-plane credentials so a GHE
	// token or default Gitea login can never be used against a mismatched project host.
	if creds != nil && rawHost != "" {
		if inferred == ForgePlatformGitHub && creds.ghConfigured {
			expectedGHHost := strings.TrimSpace(creds.ghHost)
			if expectedGHHost == "" {
				expectedGHHost = "github.com"
			}
			if !forgeHostMatches(rawHost, expectedGHHost) {
				return "", fmt.Errorf("project host %q does not match configured GitHub host %q", rawHost, expectedGHHost)
			}
		}
		if inferred == ForgePlatformGitea && creds.teaConfigured {
			if _, ok := creds.GiteaLoginNameForHost(rawHost); !ok {
				return "", fmt.Errorf("project host %q does not match any configured Gitea login", rawHost)
			}
		}
	}
	return inferred, nil
}

func splitHostOwnerRepo(project string) (string, string, string, error) {
	parts := strings.Split(strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/"), "/")
	if len(parts) < 3 {
		return "", "", "", fmt.Errorf("cannot derive owner/repo from project %q", project)
	}
	return parts[0], parts[1], parts[2], nil
}

func splitOwnerRepo(project string) (string, string, error) {
	_, owner, repo, err := splitHostOwnerRepo(project)
	if err != nil {
		return "", "", err
	}
	return owner, repo, nil
}

func (m *Manager) workflowCreateMilestone(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	title := strings.TrimSpace(req.Title)
	desc := strings.TrimSpace(req.Description)
	if title == "" {
		return nil, errors.New("create_milestone requires non-empty title")
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	if desc == "" {
		return nil, errors.New("create_milestone requires non-empty description")
	}
	dueOn := strings.TrimSpace(req.DueOn)
	if dueOn != "" {
		if _, err := time.Parse("2006-01-02", dueOn); err != nil {
			return nil, fmt.Errorf("invalid due_on %q (expected YYYY-MM-DD)", dueOn)
		}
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
		return nil, fmt.Errorf("%s create_milestone failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:    "create_milestone",
		Platform:  platform,
		Project:   project,
		CLIOutput: strings.TrimSpace(res.Output),
	}, res), nil
}

func (m *Manager) workflowCreateIssue(ctx context.Context, project, repoRoot, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	body, err := RenderIssueBody(repoRoot, m.controlPolicy.forgeWorkflow.TemplateDir, req)
	if err != nil {
		return nil, err
	}

	title := strings.TrimSpace(req.Title)
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	ms := strings.TrimSpace(req.Milestone)
	if err := validateSafeSingleLineArg(ms, "milestone"); err != nil {
		return nil, err
	}
	var cleanLabels []string
	for _, lbl := range req.Labels {
		if t := strings.TrimSpace(lbl); t != "" {
			if err := validateSafeSingleLineArg(t, "label"); err != nil {
				return nil, err
			}
			//Why: Reject Gitea comma-containing labels before dry_run returns so previews
			// match real issue creation validation.
			if platform != ForgePlatformGitHub && strings.Contains(t, ",") {
				return nil, fmt.Errorf("create_issue label %q cannot contain ',' on Gitea", t)
			}
			cleanLabels = append(cleanLabels, t)
		}
	}
	//Why: Validate single-line CLI arguments before returning dry-run previews so dry_run
	// catches the same argument-injection/newline rejections as actual issue creation.
	if req.DryRun {
		return &ForgeWorkflowResult{
			Action:       "create_issue",
			Platform:     platform,
			Project:      project,
			DryRun:       true,
			RenderedBody: body,
		}, nil
	}

	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "create", "--repo", slug, "--title", title, "--body", body}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		for _, lbl := range cleanLabels {
			args = append(args, "--label", lbl)
		}
	} else {
		cli = "tea"
		args = []string{"issues", "create", "--repo", slug, "--title", title, "--description", body}
		if ms != "" {
			args = append(args, "--milestone", ms)
		}
		if len(cleanLabels) > 0 {
			args = append(args, "--labels", strings.Join(cleanLabels, ","))
		}
	}

	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s create_issue failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:       "create_issue",
		Platform:     platform,
		Project:      project,
		RenderedBody: body,
		CLIOutput:    strings.TrimSpace(res.Output),
	}, res), nil
}

func (m *Manager) workflowCreateRelease(ctx context.Context, project, resolvedDir, platform string, req ForgeWorkflowRequest) (*ForgeWorkflowResult, error) {
	notes, err := RenderBilingualReleaseNotes(req.Tag, req.Title, req.ZH, req.EN)
	if err != nil {
		return nil, err
	}

	tag := strings.TrimSpace(req.Tag)
	title := strings.TrimSpace(req.Title)
	tgt := strings.TrimSpace(req.Target)
	if err := validateSafeSingleLineArg(tag, "tag"); err != nil {
		return nil, err
	}
	if err := validateSafeSingleLineArg(title, "title"); err != nil {
		return nil, err
	}
	if err := validateSafeSingleLineArg(tgt, "target"); err != nil {
		return nil, err
	}
	//Why: Validate tag/title/target before dry-run return so dry_run previews match the
	// exact single-line CLI validation enforced on publish.
	if req.DryRun {
		return &ForgeWorkflowResult{
			Action:       "create_release",
			Platform:     platform,
			Project:      project,
			DryRun:       true,
			RenderedBody: notes,
		}, nil
	}
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return nil, err
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"release", "create", tag, "--repo", slug, "--title", title, "--notes", notes}
		if req.Draft {
			args = append(args, "--draft")
		}
		if req.Prerelease {
			args = append(args, "--prerelease")
		}
		if tgt != "" {
			args = append(args, "--target", tgt)
		}
	} else {
		cli = "tea"
		args = []string{"releases", "create", "--repo", slug, "--tag", tag, "--title", title, "--note", notes}
		if req.Draft {
			args = append(args, "--draft")
		}
		if req.Prerelease {
			args = append(args, "--prerelease")
		}
		if tgt != "" {
			args = append(args, "--target", tgt)
		}
	}

	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s create_release failed (exit %d): %s", cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	return applySyncLogFields(&ForgeWorkflowResult{
		Action:       "create_release",
		Platform:     platform,
		Project:      project,
		RenderedBody: notes,
		CLIOutput:    strings.TrimSpace(res.Output),
	}, res), nil
}

func (m *Manager) fetchIssueBody(ctx context.Context, project, resolvedDir, platform string, issueNumber int) (string, error) {
	slug, err := m.forgeRepoSlug(project)
	if err != nil {
		return "", err
	}
	var cli string
	var args []string
	if platform == ForgePlatformGitHub {
		cli = "gh"
		args = []string{"issue", "view", strconv.Itoa(issueNumber), "--repo", slug, "--json", "body"}
	} else {
		cli = "tea"
		args = []string{"issues", strconv.Itoa(issueNumber), "--repo", slug, "--output", "json"}
	}
	res, err := m.execControlCLI(ctx, project, resolvedDir, cli, args, 0, true, false)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", fmt.Errorf("fetch issue #%d via %s failed (exit %d): %s", issueNumber, cli, res.ExitCode, strings.TrimSpace(res.Output))
	}
	if res.Truncated {
		//Why: Fail closed when issue body output exceeds the inline cap so check_item,
		// verify_gate, pr_merge, and issue_edit never evaluate truncated JSON or silently
		// treat an unparseable payload as an empty checkpoint list.
		return "", fmt.Errorf("fetch issue #%d via %s output was truncated; refusing to evaluate incomplete issue body", issueNumber, cli)
	}
	var payload struct {
		Body        string `json:"body"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(res.Output)), &payload); err != nil {
		//Why: Fail closed on invalid JSON instead of returning raw CLI output so warning
		// noise or malformed payloads cannot corrupt checkpoint parsing or bypass guards.
		return "", fmt.Errorf("fetch issue #%d via %s returned invalid JSON: %w", issueNumber, cli, err)
	}
	if payload.Body != "" {
		return payload.Body, nil
	}
	if payload.Description != "" {
		return payload.Description, nil
	}
	return "", nil
}

func extractLinkedIssueNumber(text string) int {
	m := issueLinkRe.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

func (m *Manager) evaluateGitCommitPolicyWithOverride(ctx context.Context, repoRoot, resolvedDir, project string, args []string, cmdEnv []string, policy GitCommitPolicy) error {
	orig := m.controlPolicy
	cloned := *orig
	cloned.gitCommitPolicy = policy
	// Evaluate using a temporary copy without mutating m.controlPolicy (race-free!).
	return evaluateGitCommitPolicyStatic(ctx, repoRoot, resolvedDir, project, args, cmdEnv, cloned.gitCommitPolicy)
}
