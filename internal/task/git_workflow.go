package task

import (
	"context"
	"math"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
)

const (
	defaultGitLogLimit = 20
	maxGitLogLimit     = 200
	maxTimeoutSeconds  = int64(math.MaxInt64 / time.Second)
)

// parseOptionalTimeoutSec validates an optional timeout_sec parameter (0 = default),
// rejecting negative values and values that would overflow time.Duration.
// Why: Multiplying unvalidated int seconds by time.Second can wrap negative on int64 overflow.
func parseOptionalTimeoutSec(field string, sec int) (time.Duration, error) {
	if sec < 0 {
		return 0, errcode.Newf(errcode.InvalidParams, "%s must be >= 0 (got %d)", field, sec)
	}
	if int64(sec) > maxTimeoutSeconds {
		return 0, errcode.Newf(errcode.InvalidParams, "%s exceeds maximum supported duration (got %d)", field, sec)
	}
	return time.Duration(sec) * time.Second, nil
}

var stashRefRe = regexp.MustCompile(`^stash@\{[0-9]+\}$`)

// GitWorkflowRequest is the strongly-typed request for Manager.RunGitWorkflow.
//
// Why: Replacing free-form `run_control_cli(cli="git", args=[...])` with typed
// actions eliminates CLI flag-parsing bypasses, cross-repo URL/path escapes,
// and history-rewriting operations such as `git rebase`.
type GitWorkflowRequest struct {
	Action     string
	Project    string
	WorkDir    string
	TimeoutSec int
	Background bool

	// Diff / Log / Show / RevParse
	Ref      string
	BaseRef  string
	HeadRef  string
	Staged   bool
	StatOnly bool
	NameOnly bool
	Limit    int
	Oneline  bool
	Short    bool

	// Paths / File operations (always validated inside work_dir and passed after `--`)
	Paths       []string
	All         bool
	Destination string

	// Branch / Tag / Merge / Remote sync
	Branch      string
	StartPoint  string
	Tag         string
	Message     string
	NoFF        bool
	FFOnly      bool
	Force       bool
	SetUpstream bool
	Tags        bool
	Prune       bool

	// Stash / Reset / Revert / CherryPick
	StashAction string
	StashRef    string
	ResetMode   string
	Commit      string
	NoCommit    bool
}

// GitWorkflowResult is returned by Manager.RunGitWorkflow.
type GitWorkflowResult struct {
	Action           string       `json:"action"`
	Project          string       `json:"project"`
	TaskID           string       `json:"task_id,omitempty"`
	Background       bool         `json:"background,omitempty"`
	Status           string       `json:"status,omitempty"`
	ExitCode         int          `json:"exit_code"`
	Output           string       `json:"output"`
	Truncated        bool         `json:"truncated,omitempty"`
	LogPath          string       `json:"log_path,omitempty"`
	LogID            string       `json:"log_id,omitempty"`
	DurationMs       int64        `json:"duration_ms"`
	TimedOut         bool         `json:"timed_out,omitempty"`
	RuntimeMode      runtime.Mode `json:"runtime_mode,omitempty"`
	WorkflowGuidance string       `json:"workflow_guidance,omitempty"`
	Warnings         []string     `json:"warnings,omitempty"`
}

// IsGitWorkflowReadOnlyAction reports whether action is strictly read-only for RBAC.
func IsGitWorkflowReadOnlyAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "status", "diff", "log", "show", "branch_list", "tag_list", "rev_parse":
		return true
	default:
		return false
	}
}

// RunGitWorkflow executes a strongly-typed control-plane Git action inside work_dir.
// Note: `status` and `clone` are handled by their dedicated workspace/clone helpers in
// the MCP handler and are not dispatched here.
func (m *Manager) RunGitWorkflow(ctx context.Context, req GitWorkflowRequest) (*GitWorkflowResult, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		return nil, errcode.New(errcode.InvalidParams, "git_workflow requires non-empty action")
	}
	if action == "rebase" {
		//Why: git rebase rewrites commit history and is permanently unsupported.
		return nil, errcode.New(errcode.PolicyBlocked, "git rebase is permanently unsupported in git_workflow; use merge or pull instead")
	}

	resolvedDir, err := m.guard.ResolveDir(req.WorkDir)
	if err != nil {
		return nil, err
	}
	project, err := m.resolveCanonicalProject(req.Project, req.WorkDir, resolvedDir)
	if err != nil {
		return nil, err
	}

	if req.Background && action != "fetch" && action != "pull" && action != "push" {
		return nil, errcode.Newf(errcode.InvalidParams, "git_workflow background=true is only supported for fetch, pull, and push (got %q)", action)
	}

	args, isRemote, isCommit, err := buildGitWorkflowArgs(action, resolvedDir, req)
	if err != nil {
		return nil, err
	}

	repoRoot := filepath.Join(m.guard.Root(), filepath.FromSlash(project))
	timeout, err := parseOptionalTimeoutSec("timeout_sec", req.TimeoutSec)
	if err != nil {
		return nil, err
	}
	if req.Background {
		return m.startGitWorkflowBG(action, project, repoRoot, resolvedDir, args, timeout)
	}
	if !IsGitWorkflowReadOnlyAction(action) {
		releaseWrite, lockErr := m.acquireSyncGitWriteLock(ctx, repoRoot, project, true)
		if lockErr != nil {
			return nil, lockErr
		}
		defer releaseWrite()
	}
	if action == "tag_create" {
		validatedTarget, err := m.evaluateGitReleasePolicy(ctx, repoRoot, resolvedDir, project, req.Ref, "")
		if err != nil {
			return nil, err
		}
		if validatedTarget.PolicyEnabled() {
			//Why: Pin `git tag` to the exact immutable commit OID verified by the release policy
			// gate (replacing any mutable caller ref or implicit HEAD) so checked == executed.
			args, err = pinGitTagCreateTarget(args, req.Ref, validatedTarget.CommitOID())
			if err != nil {
				return nil, err
			}
		}
	}

	res, err := m.execControlCLI(ctx, project, resolvedDir, "git", args, timeout, isRemote, isCommit)
	if err != nil {
		return nil, err
	}
	if res.ExitCode == 0 && action == "branch_delete" {
		m.ResetReviewRoundCounter(project, req.Branch)
	}
	var guidance string
	//Why: Only emit opt-in workflow_guidance after a successful branch switch/create so failed Git commands stay noise-free.
	if m.limits.WorkflowGuidanceEnabled && res.ExitCode == 0 && (action == "switch" || action == "branch_create") {
		guidance = workflow.BuildBranchGuidanceForActionWithMode(req.Branch, workflow.BranchAction(action), repoRoot, m.WorkflowGuidanceConfirmationMode())
	}
	return &GitWorkflowResult{
		Action:           action,
		Project:          project,
		ExitCode:         res.ExitCode,
		Output:           res.Output,
		Truncated:        res.Truncated,
		DurationMs:       res.DurationMs,
		TimedOut:         res.TimedOut,
		LogPath:          res.LogPath,
		LogID:            res.LogID,
		RuntimeMode:      res.RuntimeMode,
		WorkflowGuidance: guidance,
		Warnings:         res.Warnings,
	}, nil
}

func buildGitWorkflowArgs(action, resolvedDir string, req GitWorkflowRequest) (args []string, isRemote bool, isCommit bool, err error) {
	switch action {
	case "diff", "log", "show", "branch_list", "tag_list", "rev_parse":
		args, err = buildGitInspectArgs(action, resolvedDir, req)
		return args, false, false, err
	case "switch", "branch_create", "branch_delete", "add", "commit", "restore", "reset", "rm", "mv":
		args, isCommit, err = buildGitBranchWorktreeArgs(action, resolvedDir, req)
		return args, false, isCommit, err
	case "stash", "merge", "cherry_pick", "revert", "tag_create":
		args, err = buildGitHistoryArgs(action, req)
		return args, false, false, err
	case "fetch", "pull", "push":
		args, err = buildGitRemoteArgs(action, req)
		return args, true, false, err
	default:
		return nil, false, false, errcode.Newf(errcode.InvalidParams, "invalid git_workflow action %q (supported: status, clone, diff, log, show, branch_list, tag_list, rev_parse, switch, branch_create, branch_delete, add, commit, restore, reset, stash, merge, cherry_pick, revert, tag_create, rm, mv, fetch, pull, push)", req.Action)
	}
}

func buildGitInspectArgs(action, resolvedDir string, req GitWorkflowRequest) ([]string, error) {
	switch action {
	case "diff":
		args := []string{"diff"}
		if req.Staged {
			args = append(args, "--cached")
		}
		if req.StatOnly {
			args = append(args, "--stat")
		}
		if req.NameOnly {
			args = append(args, "--name-only")
		}
		baseSet := strings.TrimSpace(req.BaseRef) != ""
		headSet := strings.TrimSpace(req.HeadRef) != ""
		if headSet && !baseSet {
			//Why: Reject head_ref-only diff requests with an explicit contract error instead of
			// falling through to validateGitRefExpr("", "base_ref").
			return nil, errcode.New(errcode.InvalidParams, "git_workflow diff: head_ref requires base_ref (or pass ref for a single-ref diff)")
		}
		if baseSet {
			baseRef, bErr := validateGitRefExpr(req.BaseRef, "base_ref")
			if bErr != nil {
				return nil, bErr
			}
			args = append(args, baseRef)
			if headSet {
				headRef, hErr := validateGitRefExpr(req.HeadRef, "head_ref")
				if hErr != nil {
					return nil, hErr
				}
				args = append(args, headRef)
			}
		} else if strings.TrimSpace(req.Ref) != "" {
			ref, rErr := validateGitRefExpr(req.Ref, "ref")
			if rErr != nil {
				return nil, rErr
			}
			args = append(args, ref)
		}
		if len(req.Paths) > 0 {
			cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
			if pErr != nil {
				return nil, pErr
			}
			args = append(args, "--")
			args = append(args, cleanPaths...)
		}
		return args, nil

	case "log":
		limit := req.Limit
		if limit <= 0 {
			limit = defaultGitLogLimit
		}
		if limit > maxGitLogLimit {
			limit = maxGitLogLimit
		}
		args := []string{"log", "-n", strconv.Itoa(limit)}
		if req.Oneline {
			args = append(args, "--oneline")
		}
		if req.StatOnly {
			args = append(args, "--stat")
		}
		if strings.TrimSpace(req.Ref) != "" {
			ref, rErr := validateGitRefExpr(req.Ref, "ref")
			if rErr != nil {
				return nil, rErr
			}
			args = append(args, ref)
		}
		if len(req.Paths) > 0 {
			cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
			if pErr != nil {
				return nil, pErr
			}
			args = append(args, "--")
			args = append(args, cleanPaths...)
		}
		return args, nil

	case "show":
		ref := strings.TrimSpace(req.Ref)
		if ref == "" {
			ref = "HEAD"
		}
		validRef, rErr := validateGitRefExpr(ref, "ref")
		if rErr != nil {
			return nil, rErr
		}
		args := []string{"show"}
		if req.StatOnly {
			args = append(args, "--stat")
		}
		if req.NameOnly {
			args = append(args, "--name-only")
		}
		args = append(args, validRef)
		return args, nil

	case "branch_list":
		args := []string{"branch"}
		if req.All {
			args = append(args, "-a")
		}
		return args, nil

	case "tag_list":
		return []string{"tag", "--list"}, nil

	case "rev_parse":
		ref := strings.TrimSpace(req.Ref)
		if ref == "" {
			ref = "HEAD"
		}
		validRef, rErr := validateGitRefExpr(ref, "ref")
		if rErr != nil {
			return nil, rErr
		}
		args := []string{"rev-parse"}
		if req.Short {
			args = append(args, "--short")
		}
		args = append(args, validRef)
		return args, nil
	}
	return nil, errcode.Newf(errcode.InvalidParams, "unsupported inspect action %q", action)
}

func buildGitBranchWorktreeArgs(action, resolvedDir string, req GitWorkflowRequest) ([]string, bool, error) {
	switch action {
	case "switch":
		branch, bErr := validateGitBranchOrTagName(req.Branch, "branch")
		if bErr != nil {
			return nil, false, bErr
		}
		return []string{"switch", branch}, false, nil

	case "branch_create":
		branch, bErr := validateGitBranchOrTagName(req.Branch, "branch")
		if bErr != nil {
			return nil, false, bErr
		}
		args := []string{"checkout", "-b", branch}
		if strings.TrimSpace(req.StartPoint) != "" {
			sp, sErr := validateGitRefExpr(req.StartPoint, "start_point")
			if sErr != nil {
				return nil, false, sErr
			}
			args = append(args, sp)
		}
		return args, false, nil

	case "branch_delete":
		branch, bErr := validateGitBranchOrTagName(req.Branch, "branch")
		if bErr != nil {
			return nil, false, bErr
		}
		flag := "-d"
		if req.Force {
			flag = "-D"
		}
		return []string{"branch", flag, branch}, false, nil

	case "add":
		if req.All {
			return []string{"add", "-A"}, false, nil
		}
		if len(req.Paths) == 0 {
			return nil, false, errcode.New(errcode.InvalidParams, "git_workflow add requires paths or all=true")
		}
		cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
		if pErr != nil {
			return nil, false, pErr
		}
		return append([]string{"add", "--"}, cleanPaths...), false, nil

	case "commit":
		msg := strings.TrimSpace(req.Message)
		if msg == "" {
			return nil, false, errcode.New(errcode.InvalidParams, "git_workflow commit requires non-empty message")
		}
		if strings.ContainsRune(msg, 0) {
			return nil, false, errcode.New(errcode.InvalidParams, "git_workflow commit message cannot contain NUL bytes")
		}
		args := []string{"commit", "-m", msg}
		if req.All {
			args = append(args, "-a")
		}
		if len(req.Paths) > 0 {
			cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
			if pErr != nil {
				return nil, false, pErr
			}
			args = append(args, "--")
			args = append(args, cleanPaths...)
		}
		return args, true, nil

	case "restore":
		if len(req.Paths) == 0 {
			return nil, false, errcode.New(errcode.InvalidParams, "git_workflow restore requires non-empty paths")
		}
		cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
		if pErr != nil {
			return nil, false, pErr
		}
		args := []string{"restore"}
		if req.Staged {
			args = append(args, "--staged")
		}
		args = append(args, "--")
		args = append(args, cleanPaths...)
		return args, false, nil

	case "reset":
		mode := strings.ToLower(strings.TrimSpace(req.ResetMode))
		if mode == "" {
			mode = "mixed"
		}
		ref := strings.TrimSpace(req.Ref)
		if ref == "" {
			ref = "HEAD"
		}
		validRef, rErr := validateGitRefExpr(ref, "ref")
		if rErr != nil {
			return nil, false, rErr
		}
		if len(req.Paths) > 0 {
			//Why: Validate reset_mode and ref before the pathspec branch so forbidden modes
			// (e.g. hard) and caller-supplied refs are never silently ignored with paths.
			if mode == "hard" {
				return nil, false, errcode.Newf(errcode.PolicyBlocked, "git_workflow reset mode %q is not supported with paths (only mixed)", req.ResetMode)
			}
			if mode != "mixed" {
				return nil, false, errcode.Newf(errcode.InvalidParams, "git_workflow reset mode %q is not supported with paths (only mixed)", req.ResetMode)
			}
			cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
			if pErr != nil {
				return nil, false, pErr
			}
			return append([]string{"reset", validRef, "--"}, cleanPaths...), false, nil
		}
		if mode == "hard" {
			return nil, false, errcode.Newf(errcode.PolicyBlocked, "git_workflow reset mode %q is not supported (only soft or mixed; use restore for working-tree files)", req.ResetMode)
		}
		if mode != "soft" && mode != "mixed" {
			return nil, false, errcode.Newf(errcode.InvalidParams, "git_workflow reset mode %q is not supported (only soft or mixed; use restore for working-tree files)", req.ResetMode)
		}
		return []string{"reset", "--" + mode, validRef}, false, nil

	case "rm":
		if len(req.Paths) == 0 {
			return nil, false, errcode.New(errcode.InvalidParams, "git_workflow rm requires non-empty paths")
		}
		cleanPaths, pErr := validateGitWorkspacePaths(req.Paths, resolvedDir)
		if pErr != nil {
			return nil, false, pErr
		}
		args := []string{"rm"}
		if req.Staged {
			args = append(args, "--cached")
		}
		args = append(args, "--")
		args = append(args, cleanPaths...)
		return args, false, nil

	case "mv":
		if len(req.Paths) != 1 || strings.TrimSpace(req.Destination) == "" {
			return nil, false, errcode.New(errcode.InvalidParams, "git_workflow mv requires exactly 1 source path in paths and non-empty destination")
		}
		cleanPaths, pErr := validateGitWorkspacePaths([]string{req.Paths[0], req.Destination}, resolvedDir)
		if pErr != nil {
			return nil, false, pErr
		}
		return []string{"mv", "--", cleanPaths[0], cleanPaths[1]}, false, nil
	}
	return nil, false, errcode.Newf(errcode.InvalidParams, "unsupported branch/worktree action %q", action)
}

func buildGitHistoryArgs(action string, req GitWorkflowRequest) ([]string, error) {
	switch action {
	case "stash":
		sub := strings.ToLower(strings.TrimSpace(req.StashAction))
		if sub == "" {
			sub = "push"
		}
		switch sub {
		case "push":
			args := []string{"stash", "push"}
			if msg := strings.TrimSpace(req.Message); msg != "" {
				if err := validateSafeSingleLineArg(msg, "message"); err != nil {
					return nil, err
				}
				args = append(args, "-m", msg)
			}
			return args, nil
		case "list":
			return []string{"stash", "list"}, nil
		case "pop", "apply", "drop":
			args := []string{"stash", sub}
			if ref := strings.TrimSpace(req.StashRef); ref != "" {
				if !stashRefRe.MatchString(ref) {
					return nil, errcode.Newf(errcode.InvalidParams, "invalid stash_ref %q (expected stash@{N})", req.StashRef)
				}
				args = append(args, ref)
			}
			return args, nil
		default:
			return nil, errcode.Newf(errcode.InvalidParams, "invalid stash_action %q (must be push, list, pop, apply, or drop)", req.StashAction)
		}

	case "merge":
		target := strings.TrimSpace(req.Branch)
		if target == "" {
			target = strings.TrimSpace(req.Ref)
		}
		validTarget, tErr := validateGitRefExpr(target, "branch")
		if tErr != nil {
			return nil, tErr
		}
		args := []string{"merge"}
		if req.NoFF {
			args = append(args, "--no-ff")
		}
		if req.FFOnly {
			args = append(args, "--ff-only")
		}
		if msg := strings.TrimSpace(req.Message); msg != "" {
			if strings.ContainsRune(msg, 0) {
				return nil, errcode.New(errcode.InvalidParams, "git_workflow merge message cannot contain NUL bytes")
			}
			args = append(args, "-m", msg)
		}
		args = append(args, validTarget)
		return args, nil

	case "cherry_pick":
		commit, cErr := validateGitRefExpr(req.Commit, "commit")
		if cErr != nil {
			return nil, cErr
		}
		args := []string{"cherry-pick"}
		if req.NoCommit {
			args = append(args, "-n")
		}
		args = append(args, commit)
		return args, nil

	case "revert":
		commit, cErr := validateGitRefExpr(req.Commit, "commit")
		if cErr != nil {
			return nil, cErr
		}
		args := []string{"revert", "--no-edit"}
		if req.NoCommit {
			args = append(args, "-n")
		}
		args = append(args, commit)
		return args, nil

	case "tag_create":
		tag, tErr := validateGitBranchOrTagName(req.Tag, "tag")
		if tErr != nil {
			return nil, tErr
		}
		var args []string
		if msg := strings.TrimSpace(req.Message); msg != "" {
			if strings.ContainsRune(msg, 0) {
				return nil, errcode.New(errcode.InvalidParams, "git_workflow tag message cannot contain NUL bytes")
			}
			args = []string{"tag", "-a", tag, "-m", msg}
		} else {
			args = []string{"tag", tag}
		}
		if strings.TrimSpace(req.Ref) != "" {
			ref, rErr := validateGitRefExpr(req.Ref, "ref")
			if rErr != nil {
				return nil, rErr
			}
			args = append(args, ref)
		}
		return args, nil
	}
	return nil, errcode.Newf(errcode.InvalidParams, "unsupported history action %q", action)
}

func buildGitRemoteArgs(action string, req GitWorkflowRequest) ([]string, error) {
	switch action {
	case "fetch":
		//Why: Lock remote strictly to `origin` (validated against canonical project in execControlCLI)
		// so callers cannot fetch from arbitrary external URLs or local filesystem paths.
		args := []string{"fetch"}
		if req.Prune {
			args = append(args, "--prune")
		}
		if req.Tags {
			args = append(args, "--tags")
		}
		args = append(args, "origin")
		if strings.TrimSpace(req.Branch) != "" {
			branch, bErr := validateGitBranchOrTagName(req.Branch, "branch")
			if bErr != nil {
				return nil, bErr
			}
			args = append(args, branch)
		}
		return args, nil

	case "pull":
		//Why: Always pass --no-rebase (even with --ff-only) so a repo-local pull.rebase=true
		// or branch.<name>.rebase=true config can never trigger a history-rewriting rebase.
		args := []string{"pull", "--no-rebase"}
		if req.FFOnly {
			args = append(args, "--ff-only")
		}
		args = append(args, "origin")
		if strings.TrimSpace(req.Branch) != "" {
			branch, bErr := validateGitBranchOrTagName(req.Branch, "branch")
			if bErr != nil {
				return nil, bErr
			}
			args = append(args, branch)
		}
		return args, nil

	case "push":
		//Why: Lock remote to `origin` and reject `force=true` fail-closed to prevent destructive
		// remote history rewrites or cross-repository exfiltration.
		if req.Force {
			return nil, errcode.New(errcode.PolicyBlocked, "git push --force is permanently unsupported in git_workflow")
		}
		args := []string{"push"}
		if req.SetUpstream {
			args = append(args, "-u")
		}
		if req.Tags {
			args = append(args, "--tags")
		}
		args = append(args, "origin")
		if strings.TrimSpace(req.Branch) != "" {
			branch, bErr := validateGitBranchOrTagName(req.Branch, "branch")
			if bErr != nil {
				return nil, bErr
			}
			args = append(args, branch)
		}
		return args, nil
	}
	return nil, errcode.Newf(errcode.InvalidParams, "unsupported remote action %q", action)
}

func validateGitBranchOrTagName(raw, fieldName string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errcode.Newf(errcode.InvalidParams, "git_workflow requires non-empty %s", fieldName)
	}
	if strings.HasPrefix(v, "-") || strings.HasPrefix(v, "+") {
		return "", errcode.Newf(errcode.InvalidParams, "git_workflow %s %q cannot start with '-' or '+'", fieldName, raw)
	}
	if strings.ContainsAny(v, " \t\r\n\x00\\~^:?*[]") ||
		strings.Contains(v, "..") ||
		strings.Contains(v, "@{") ||
		strings.HasPrefix(v, "/") ||
		strings.HasSuffix(v, "/") ||
		strings.HasSuffix(v, ".lock") {
		return "", errcode.Newf(errcode.InvalidParams, "git_workflow %s %q contains invalid ref characters", fieldName, raw)
	}
	return v, nil
}

func validateGitRefExpr(raw, fieldName string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", errcode.Newf(errcode.InvalidParams, "git_workflow requires non-empty %s", fieldName)
	}
	if strings.HasPrefix(v, "-") {
		return "", errcode.Newf(errcode.InvalidParams, "git_workflow %s %q cannot start with '-'", fieldName, raw)
	}
	if strings.ContainsAny(v, " \t\r\n\x00") || strings.Contains(v, "://") || strings.Contains(v, "::") {
		return "", errcode.Newf(errcode.InvalidParams, "git_workflow %s %q contains invalid characters", fieldName, raw)
	}
	return v, nil
}

func validateGitWorkspacePaths(paths []string, resolvedDir string) ([]string, error) {
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := strings.TrimSpace(raw)
		if p == "" {
			return nil, errcode.New(errcode.InvalidParams, "git_workflow paths cannot contain empty entries")
		}
		if strings.ContainsAny(p, "\r\n\x00") {
			return nil, errcode.Newf(errcode.InvalidParams, "git_workflow path %q contains invalid control characters", raw)
		}
		if strings.HasPrefix(p, "-") || strings.HasPrefix(p, ":") {
			return nil, errcode.Newf(errcode.InvalidParams, "git_workflow path %q cannot start with '-' or ':'", raw)
		}
		if bad, reason := isOutsideWorkspaceFilePathInDir(p, resolvedDir); bad {
			return nil, errcode.Newf(errcode.PolicyBlocked, "git_workflow path %q %s", raw, reason)
		}
		clean := filepath.ToSlash(filepath.Clean(p))
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, errcode.Newf(errcode.PolicyBlocked, "git_workflow path %q escapes repository workspace", raw)
		}
		//Why: Enforce parity with apply_patch/read_file/SafeRoot by rejecting .git metadata
		// segments (including case/trailing-dot variants) in git_workflow pathspecs.
		if security.HasGitMetadataSegment(clean) {
			return nil, errcode.Newf(errcode.PolicyBlocked, "git_workflow path %q must not target .git metadata paths", raw)
		}
		out = append(out, clean)
	}
	return out, nil
}
