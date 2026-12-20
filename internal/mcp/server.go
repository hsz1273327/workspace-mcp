package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"path"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

// Dependencies bundles all services required to wire the MCP HTTP server.
type Dependencies struct {
	Version     string
	Config      *config.Config
	Logger      *slog.Logger
	Auth        security.HTTPMiddleware
	OAuthServer *security.BuiltinOAuthServer
	Authorizer  *security.ClientAuthorizer
	Workspace   *workspace.Service
	Tasks       *task.Manager
	Preview     *preview.Service
	Subagent    *subagent.Engine
}

// ListWorkspacesInput is the input schema for list_workspaces.
type ListWorkspacesInput struct{}

// DevContainerControlInput is the input schema for devcontainer_control.
type DevContainerControlInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Repository directory using dot-free workspace alias (ws_...) or canonical <host>/<owner>/<repo>/..."`
	Action     string `json:"action" jsonschema:"Lifecycle action to perform: status, up, rebuild, or stop"`
	Background bool   `json:"background,omitempty" jsonschema:"Run up or rebuild as a background task returning task_id for bg_task(action=wait) (recommended when pulling or building Dev Container images)"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional timeout in seconds for up, rebuild, or stop"`
}

// ListDirInput is the input schema for list_dir.
type ListDirInput struct {
	Dir           string `json:"dir" jsonschema:"Directory path using dot-free workspace alias from list_workspaces (e.g. ws_repo_a1b2c3 or ws_repo_a1b2c3/internal) or canonical <host>/<owner>/<repo>/..."`
	MaxDepth      int    `json:"max_depth,omitempty" jsonschema:"Maximum recursion depth (default 1, max 5)"`
	IncludeHidden bool   `json:"include_hidden,omitempty" jsonschema:"Include dotfiles and hidden directories (default false)"`
	MaxEntries    int    `json:"max_entries,omitempty" jsonschema:"Maximum entries to return (default 200, max 1000)"`
}

// ReadFileInput is the input schema for read_file.
type ReadFileInput struct {
	Path      string `json:"path" jsonschema:"File path using dot-free workspace alias (e.g. ws_repo_a1b2c3/README.md) or canonical <host>/<owner>/<repo>/..."`
	StartLine int    `json:"start_line,omitempty" jsonschema:"1-based starting line number (default 1)"`
	MaxLines  int    `json:"max_lines,omitempty" jsonschema:"Maximum number of lines to read (default 200, max 1000)"`
}

// ApplyPatchInput is the input schema for apply_patch.
type ApplyPatchInput struct {
	WorkDir string `json:"work_dir" jsonschema:"Target repository directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>"`
	Patch   string `json:"patch" jsonschema:"Standard Unified Diff patch (git diff / diff -u format) supporting single- or multi-file create (--- /dev/null), modify, and delete (+++ /dev/null) operations"`
	DryRun  bool   `json:"dry_run,omitempty" jsonschema:"If true, validate all hunks and return affected file summaries without modifying files on disk (default false)"`
}

// ReadMediaInput is the input schema for read_media.
type ReadMediaInput struct {
	Path          string `json:"path,omitempty" jsonschema:"Workspace media file path (image: PNG, JPEG, WebP, GIF; audio: WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM; max 5 MiB) using dot-free alias (e.g. ws_repo_a1b2c3/shots/frame.png) or canonical <host>/<owner>/<repo>/... (mutually exclusive with container_path)"`
	WorkDir       string `json:"work_dir,omitempty" jsonschema:"Repository directory (ws_... alias or canonical path) required when reading container_path from a DevContainer"`
	ContainerPath string `json:"container_path,omitempty" jsonschema:"Absolute media file path inside the repository's DevContainer (e.g. /tmp/shot.png or /tmp/demo.mp3); requires work_dir and DevContainer runtime"`
}

// SharedAssetsInput is the input schema for shared_assets.
type SharedAssetsInput struct {
	Action     string `json:"action" jsonschema:"Shared assets action: list (browse shared inbox and optional outbox), import (copy from shared space into a repo), export (copy from a repo into shared outbox; requires outbox_dir and allow_shared_space_write), or sync (trigger/poll external sidecar sync)"`
	SubDir     string `json:"sub_dir,omitempty" jsonschema:"Optional subdirectory relative to the shared assets space (for action=list; use outbox or outbox/<dir> to browse exported files when outbox is enabled)"`
	MaxDepth   int    `json:"max_depth,omitempty" jsonschema:"Maximum recursion depth (default 2, max 5, for action=list)"`
	MaxEntries int    `json:"max_entries,omitempty" jsonschema:"Maximum entries to return (default 200, max 1000, for action=list)"`
	Source     string `json:"source,omitempty" jsonschema:"Source path: relative shared asset path (or outbox/<path>) for action=import; repository path (ws_... or canonical) for action=export"`
	Dest       string `json:"dest,omitempty" jsonschema:"Destination path: repository path (ws_... or canonical) for action=import; relative outbox path (e.g. reports/report.pdf) for action=export"`
	Overwrite  bool   `json:"overwrite,omitempty" jsonschema:"Overwrite destination file if it already exists (default false, for action=import and action=export)"`
	Target     string `json:"target,omitempty" jsonschema:"Sync target for action=sync: inbox (default) or outbox (requires outbox_sync_url and allow_shared_space_write)"`
	JobID      any    `json:"job_id,omitempty" jsonschema:"Optional async sync job ID returned by shared_assets(action=sync) when _async is enabled; when provided, queries job status instead of triggering a new sync"`
}

// PreviewGalleryItemInput defines one artifact entry for multi-artifact gallery mode in create_preview_link.
type PreviewGalleryItemInput struct {
	Path          string `json:"path,omitempty" jsonschema:"Workspace file path using dot-free alias (ws_.../file) or canonical path (mutually exclusive with container_path)"`
	WorkDir       string `json:"work_dir,omitempty" jsonschema:"Repository directory (ws_... alias or canonical path) required when reading container_path from a DevContainer"`
	ContainerPath string `json:"container_path,omitempty" jsonschema:"Absolute file path inside the repository's DevContainer (e.g. /tmp/shot.png); requires work_dir and DevContainer runtime"`
	Filename      string `json:"filename,omitempty" jsonschema:"Optional override filename (basename only)"`
	Label         string `json:"label,omitempty" jsonschema:"Optional display label/caption in the comparison gallery"`
}

// CreatePreviewLinkInput is the input schema for create_preview_link.
type CreatePreviewLinkInput struct {
	Path          string                    `json:"path,omitempty" jsonschema:"Workspace file path using dot-free alias (e.g. ws_repo_a1b2c3/out/demo.wav) or canonical <host>/<owner>/<repo>/... (mutually exclusive with container_path and items)"`
	WorkDir       string                    `json:"work_dir,omitempty" jsonschema:"Repository directory (ws_... alias or canonical path) required when reading container_path from a DevContainer"`
	ContainerPath string                    `json:"container_path,omitempty" jsonschema:"Absolute file path inside the repository's DevContainer (e.g. /tmp/demo.mp3); requires work_dir and DevContainer runtime"`
	Filename      string                    `json:"filename,omitempty" jsonschema:"Optional override filename for the signed preview/download link (basename only)"`
	Title         string                    `json:"title,omitempty" jsonschema:"Optional gallery title when items is provided"`
	Items         []PreviewGalleryItemInput `json:"items,omitempty" jsonschema:"Optional list of up to 20 static artifacts to render as a single-page side-by-side comparison gallery (mutually exclusive with top-level path/container_path)"`
	TTLMinutes    int                       `json:"ttl_minutes,omitempty" jsonschema:"Optional link lifetime in minutes (defaults to server preview.default_ttl, capped at preview.max_ttl)"`
}

// SearchCodeInput is the input schema for search_code.
type SearchCodeInput struct {
	Dir        string `json:"dir" jsonschema:"Directory path using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>"`
	Pattern    string `json:"pattern" jsonschema:"Regular expression pattern to match"`
	MaxResults int    `json:"max_results,omitempty" jsonschema:"Maximum matches to return (default 50, max 200)"`
}

// RunCommandInput is the input schema for run_bash and run_python.
type RunCommandInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>/..."`
	Script     string `json:"script" jsonschema:"Script or command body to execute"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional sync timeout in seconds (default 30s, capped at server max_sync_timeout default 45s; use start_bg for >15-20s operations)"`
}

// GitWorkflowInput is the strongly-typed input schema for git_workflow.
type GitWorkflowInput struct {
	Action     string `json:"action" jsonschema:"Git workflow action. Read-only: status, diff, log, show, branch_list, tag_list, rev_parse. Write-gated: clone, switch, branch_create, branch_delete, add, commit, restore, reset (soft/mixed only), stash, merge, cherry_pick, revert, tag_create, rm, mv, fetch, pull (--no-rebase/--ff-only), push (origin only, no --force). Note: rebase is permanently unsupported."`
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir,omitempty" jsonschema:"Repository directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo> (required for all actions except clone)"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds"`

	// Clone parameters (action=clone)
	Provider   string `json:"provider,omitempty" jsonschema:"For action=clone: recommended URL-free provider or workspace.host_aliases key (e.g. github, gitlab, bitbucket, codeberg, or custom alias) used with owner and repo"`
	Host       string `json:"host,omitempty" jsonschema:"For action=clone: optional explicit Git host when provider is not used"`
	Owner      string `json:"owner,omitempty" jsonschema:"For action=clone: repository owner or organization name (used with provider or host)"`
	Repo       string `json:"repo,omitempty" jsonschema:"For action=clone: repository name (used with provider or host)"`
	Protocol   string `json:"protocol,omitempty" jsonschema:"For action=clone: clone protocol when using provider/host: https (default) or ssh"`
	URL        string `json:"url,omitempty" jsonschema:"For action=clone: legacy full Git repository URL (prefer provider+owner+repo)"`
	Depth      int    `json:"depth,omitempty" jsonschema:"For action=clone: optional shallow clone depth (positive integer)"`
	Background bool   `json:"background,omitempty" jsonschema:"For action=clone: run git clone as a background task returning task_id for bg_task(action=wait)"`

	// Diff / Log / Show / RevParse
	Ref      string `json:"ref,omitempty" jsonschema:"Git ref/commit/range for diff, log, show, or rev_parse"`
	BaseRef  string `json:"base_ref,omitempty" jsonschema:"Base ref for diff range (used with head_ref)"`
	HeadRef  string `json:"head_ref,omitempty" jsonschema:"Head ref for diff range (used with base_ref)"`
	Staged   bool   `json:"staged,omitempty" jsonschema:"For diff/restore: operate on staged index changes"`
	StatOnly bool   `json:"stat_only,omitempty" jsonschema:"For diff/show: show diffstat summary only"`
	NameOnly bool   `json:"name_only,omitempty" jsonschema:"For diff/show: show changed file names only"`
	Limit    int    `json:"limit,omitempty" jsonschema:"For log: maximum commits to return (default 20, max 200)"`
	Oneline  bool   `json:"oneline,omitempty" jsonschema:"For log: compact one-line format"`
	Short    bool   `json:"short,omitempty" jsonschema:"For rev_parse: print short SHA"`

	// Paths / File operations (validated inside work_dir)
	Paths       []string `json:"paths,omitempty" jsonschema:"Repository-relative file paths (for diff, log, add, commit, restore, reset, rm, mv)"`
	All         bool     `json:"all,omitempty" jsonschema:"For add: stage all changes (git add -A); for branch_list: include remote branches"`
	Destination string   `json:"destination,omitempty" jsonschema:"For mv: destination repository-relative path"`

	// Branch / Tag / Merge / Remote sync
	Branch      string `json:"branch,omitempty" jsonschema:"Branch name (for clone, switch, branch_create, branch_delete, merge, pull, push)"`
	StartPoint  string `json:"start_point,omitempty" jsonschema:"Optional start ref for branch_create"`
	Tag         string `json:"tag,omitempty" jsonschema:"Tag name (for tag_create)"`
	Message     string `json:"message,omitempty" jsonschema:"Commit, tag, or stash message"`
	NoFF        bool   `json:"no_ff,omitempty" jsonschema:"For merge: create a merge commit (--no-ff)"`
	FFOnly      bool   `json:"ff_only,omitempty" jsonschema:"For merge/pull: fast-forward only (--ff-only)"`
	Force       bool   `json:"force,omitempty" jsonschema:"For branch_delete: force-delete unmerged branch (-D). Ignored/forbidden on push."`
	SetUpstream bool   `json:"set_upstream,omitempty" jsonschema:"For push: set upstream tracking (-u)"`
	Tags        bool   `json:"tags,omitempty" jsonschema:"For fetch/push: include tags (--tags)"`
	Prune       bool   `json:"prune,omitempty" jsonschema:"For fetch: prune deleted remote-tracking branches (--prune)"`

	// Stash / Reset / Revert / CherryPick
	StashAction string `json:"stash_action,omitempty" jsonschema:"For stash: list, push, pop, apply, or drop"`
	StashRef    string `json:"stash_ref,omitempty" jsonschema:"For stash pop/apply/drop: stash ref such as stash@{0}"`
	ResetMode   string `json:"reset_mode,omitempty" jsonschema:"For reset: soft or mixed (default mixed; hard is forbidden)"`
	Commit      string `json:"commit,omitempty" jsonschema:"Target commit SHA or ref (for cherry_pick, revert, tag_create)"`
	NoCommit    bool   `json:"no_commit,omitempty" jsonschema:"For cherry_pick/revert: apply changes without creating a commit (--no-commit)"`
}

// ForgeWorkflowInput is the input schema for forge_workflow.
type ForgeWorkflowInput struct {
	Action         string                         `json:"action" jsonschema:"Workflow action. Read-only: list_milestones, list_issues, verify_gate, pr_list, pr_view, pr_checks, issue_view, run_list, run_view, release_list, release_view, auth_status. Write-gated: create_milestone, create_issue, check_item, create_release, pr_create, pr_comment, pr_edit, pr_merge (merge/squash only, no rebase), issue_comment, issue_edit, issue_close."`
	Project        string                         `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir        string                         `json:"work_dir" jsonschema:"Repository directory using dot-free workspace alias (ws_...) or canonical <host>/<owner>/<repo>"`
	Platform       string                         `json:"platform,omitempty" jsonschema:"Optional forge platform override: github or gitea (auto-detected from repository host when omitted)"`
	Title          string                         `json:"title,omitempty" jsonschema:"Title for create_milestone, create_issue, create_release, pr_create, pr_edit, or issue_edit"`
	Description    string                         `json:"description,omitempty" jsonschema:"Goal description for create_milestone"`
	DueOn          string                         `json:"due_on,omitempty" jsonschema:"Optional milestone due date (YYYY-MM-DD)"`
	State          string                         `json:"state,omitempty" jsonschema:"Optional state filter for list_milestones, list_issues, and pr_list (open, closed, merged, all)"`
	Limit          int                            `json:"limit,omitempty" jsonschema:"Optional max items for list actions (default 30, max 100)"`
	Background     string                         `json:"background,omitempty" jsonschema:"Issue background section (for create_issue)"`
	Scope          string                         `json:"scope,omitempty" jsonschema:"Issue proposed scope section (for create_issue)"`
	Invariants     string                         `json:"invariants,omitempty" jsonschema:"Optional security/engineering invariants section (for create_issue)"`
	Checkpoints    []task.WorkflowCheckpointInput `json:"checkpoints,omitempty" jsonschema:"Structured checkpoints list [{kind: research|dev|test|docs|review, text: ...}] (for create_issue)"`
	Milestone      string                         `json:"milestone,omitempty" jsonschema:"Optional milestone name (for create_issue, issue_edit, or list_issues filter)"`
	Labels         []string                       `json:"labels,omitempty" jsonschema:"Optional label names (for create_issue, pr_create, or list_issues filter)"`
	IssueNumber    int                            `json:"issue_number,omitempty" jsonschema:"Target issue number (for check_item, verify_gate, issue_view, issue_comment, issue_edit, issue_close)"`
	ItemIndex      int                            `json:"item_index,omitempty" jsonschema:"1-based checkpoint index to mark complete (for check_item)"`
	ItemMatch      string                         `json:"item_match,omitempty" jsonschema:"Substring matching a checkpoint item when item_index is omitted (for check_item)"`
	EvidenceID     string                         `json:"evidence_id,omitempty" jsonschema:"Optional control-plane task ID (e.g. rev-... or bg-...) or external CI/run reference verifying the checkpoint (for check_item)"`
	Note           string                         `json:"note,omitempty" jsonschema:"Traceable evidence note for research/dev or external checkpoints (for check_item; balanced parentheses allowed)"`
	EvidenceSource string                         `json:"evidence_source,omitempty" jsonschema:"Evidence source for check_item: control_plane (default; verifies local start_bg/review_code/docs checks) or external (allows external CI/terminal evidence with required note or evidence_id, tagged as external)"`
	Tag            string                         `json:"tag,omitempty" jsonschema:"Semver release tag such as v0.5.0 (for create_release or release_view)"`
	Target         string                         `json:"target,omitempty" jsonschema:"Optional target branch or commit SHA (for create_release)"`
	Draft          bool                           `json:"draft,omitempty" jsonschema:"Create release or PR as draft (for create_release or pr_create)"`
	Prerelease     bool                           `json:"prerelease,omitempty" jsonschema:"Mark release as prerelease (for create_release)"`
	DryRun         bool                           `json:"dry_run,omitempty" jsonschema:"Render and validate template without publishing (for create_issue and create_release)"`
	ZH             *task.ReleaseNotesLang         `json:"zh,omitempty" jsonschema:"Chinese release notes sections {behavior_changes, new_features, bug_fixes, improvements} (required for create_release)"`
	EN             *task.ReleaseNotesLang         `json:"en,omitempty" jsonschema:"English release notes sections {behavior_changes, new_features, bug_fixes, improvements} (required for create_release)"`
	PRNumber       int                            `json:"pr_number,omitempty" jsonschema:"Target pull request number (for pr_view, pr_comment, pr_edit, pr_merge, pr_checks)"`
	Body           string                         `json:"body,omitempty" jsonschema:"Body/comment text (for pr_create, pr_comment, pr_edit, issue_comment, issue_edit)"`
	Base           string                         `json:"base,omitempty" jsonschema:"Target base branch (for pr_create, pr_edit)"`
	Head           string                         `json:"head,omitempty" jsonschema:"Source head branch (for pr_create)"`
	AddLabels      []string                       `json:"add_labels,omitempty" jsonschema:"Labels to add (for pr_edit, issue_edit)"`
	RemoveLabels   []string                       `json:"remove_labels,omitempty" jsonschema:"Labels to remove (for pr_edit, issue_edit)"`
	MergeMethod    string                         `json:"merge_method,omitempty" jsonschema:"For pr_merge: merge or squash (default merge; rebase is permanently unsupported)"`
	DeleteBranch   bool                           `json:"delete_branch,omitempty" jsonschema:"For pr_merge: delete remote head branch after merge"`
	Reason         string                         `json:"reason,omitempty" jsonschema:"For issue_close (GitHub): completed or not_planned"`
	Branch         string                         `json:"branch,omitempty" jsonschema:"For run_list: filter CI runs by branch"`
	Workflow       string                         `json:"workflow,omitempty" jsonschema:"For run_list: filter CI runs by workflow file or name"`
	RunID          int64                          `json:"run_id,omitempty" jsonschema:"For run_view: numeric CI workflow run ID"`
	LogFailed      bool                           `json:"log_failed,omitempty" jsonschema:"For run_view: include failed step logs (--log-failed)"`
}

// StartBGInput is the input schema for start_bg.
type StartBGInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>/..."`
	Command    string `json:"command" jsonschema:"Shell command to run in the background"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional maximum lifetime in seconds"`
}

// BGTaskInput is the input schema for bg_task.
type BGTaskInput struct {
	Action         string `json:"action" jsonschema:"Background task action: list (list all tracked tasks), wait (wait for completion or poll incremental output; set wait_timeout_sec=0 for immediate non-blocking poll), or kill (terminate a running task and its process group)"`
	ID             string `json:"id,omitempty" jsonschema:"Background task ID returned by start_bg, git_workflow(action=clone, background=true), devcontainer_control(background=true), review_code, or dispatch_subagent (required for action=wait and action=kill)"`
	Offset         int64  `json:"offset,omitempty" jsonschema:"Byte offset to read incremental output from (for action=wait)"`
	MaxBytes       int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes to return (default 32768, for action=wait)"`
	WaitTimeoutSec *int   `json:"wait_timeout_sec,omitempty" jsonschema:"Seconds to wait for completion (for action=wait): 0 for immediate non-blocking poll, omitted uses server default (default 25s), clamped to server/per-client max_bg_wait_timeout (default 60s)"`
	RawOutput      bool   `json:"raw_output,omitempty" jsonschema:"If true, return raw bytes without stripping ANSI sequences or collapsing carriage-return progress bars (default false, for action=wait; set true for offset-consistent streaming when ANSI/CR sequences may span chunk boundaries)"`
}

// RuntimeOpsInput is the input schema for runtime_ops.
type RuntimeOpsInput struct {
	Action string   `json:"action" jsonschema:"Runtime operations action: diagnostics (read-only cgroup, goroutine, zombie, storage, and sidecar health summary) or gc (whitelisted safe garbage collection; requires write capability)"`
	DryRun *bool    `json:"dry_run,omitempty" jsonschema:"For action=gc: preview reclaimable items without deleting (default true; pass false to execute cleanup)"`
	Scopes []string `json:"scopes,omitempty" jsonschema:"For action=gc: whitelisted scopes to clean (idle_devcontainers, orphan_review_worktrees, expired_logs, docker_dangling; defaults to first three)"`
}

// NewServer constructs an official MCP Go SDK server with all workspace-mcp tools registered.
func NewServer(deps Dependencies) (*sdkmcp.Server, error) {
	if deps.Workspace == nil || deps.Tasks == nil {
		return nil, errors.New("workspace service and task manager are required")
	}
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	authz, err := resolveAuthorizer(deps)
	if err != nil {
		return nil, fmt.Errorf("initialize client authorizer: %w", err)
	}

	readOnlyAnn := &sdkmcp.ToolAnnotations{ReadOnlyHint: true}
	var assetsCfg config.AssetsConfig
	if deps.Config != nil {
		assetsCfg = deps.Config.Assets
	}

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:    "workspace-mcp",
		Title:   "Workspace MCP",
		Version: ver,
		Icons:   serverIcons(deps.Config),
	}, nil)
	if authz.Enabled() {
		srv.AddReceivingMiddleware(
			auditReceivingMiddleware(deps.Logger, deps.Workspace, deps.Tasks, deps.Config),
			rbacReceivingMiddleware(authz),
		)
	} else {
		srv.AddReceivingMiddleware(auditReceivingMiddleware(deps.Logger, deps.Workspace, deps.Tasks, deps.Config))
	}

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "list_workspaces",
		Description: "List allowed repositories along with their dot-free workspace alias (ws_...), canonical <host>/<owner>/<repo> name, and Git/DevContainer indicators. Prefer passing the dot-free alias to other tools to avoid MCP host URL filtering.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ ListWorkspacesInput) (*sdkmcp.CallToolResult, any, error) {
		list, err := deps.Workspace.ListWorkspaces()
		if err != nil {
			return nil, nil, err
		}
		if clientID := security.OAuthClientIDFromContext(ctx); clientID != "" && authz.Enabled() {
			filtered := make([]workspace.Info, 0, len(list))
			for _, item := range list {
				if authz.AllowProject(clientID, item.Name) {
					filtered = append(filtered, item)
				}
			}
			list = filtered
		}
		return jsonToolResult(map[string]any{"workspaces": list})
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "devcontainer_control",
		Description: "Inspect status, start/warm up (up), rebuild (--remove-existing-container), or stop the Dev Container for a repository (accepts dot-free workspace alias ws_... or canonical path). Set background=true for up or rebuild when pulling/building large images, then track progress with bg_task(action=wait).",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in DevContainerControlInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := deps.Workspace.ResolveProject(in.Project)
		if err != nil {
			return nil, nil, err
		}
		if proj != "" {
			if err := authorizeProjectID(ctx, authz, proj); err != nil {
				return nil, nil, err
			}
		}
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.ControlDevContainerWithOptions(ctx, task.DevContainerControlOptions{
			Project:    proj,
			WorkDir:    in.WorkDir,
			Action:     in.Action,
			Background: in.Background,
			Timeout:    time.Duration(in.TimeoutSec) * time.Second,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "list_dir",
		Description: "Read-only directory listing for a repository or subdirectory (accepts dot-free workspace alias ws_... or canonical path). Use this instead of run_bash(ls) to inspect directory structure.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ListDirInput) (*sdkmcp.CallToolResult, any, error) {
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Dir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Workspace.ListDir(in.Dir, in.MaxDepth, in.IncludeHidden, in.MaxEntries)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Dir)
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "read_file",
		Description: "Read a bounded range of lines from a file inside a repository (accepts dot-free workspace alias ws_.../file or canonical path).",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ReadFileInput) (*sdkmcp.CallToolResult, any, error) {
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Path); err != nil {
			return nil, nil, err
		}
		res, err := deps.Workspace.ReadFileContext(ctx, in.Path, in.StartLine, in.MaxLines)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Path)
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "apply_patch",
		Description: "Atomically apply a standard Unified Diff patch (single- or multi-file create, modify, delete) in-process inside a repository (accepts dot-free workspace alias ws_... or canonical path). Validates all hunks and exact context lines in memory before writing; refuses symlinks, path traversal, and .git/ metadata edits. Set dry_run=true to preview changes without writing.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ApplyPatchInput) (*sdkmcp.CallToolResult, any, error) {
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
			return nil, nil, err
		}
		if !in.DryRun && deps.Tasks != nil {
			releaseWrite, lockErr := deps.Tasks.BeginRepoWriteActivityContext(ctx, in.WorkDir)
			if lockErr != nil {
				return nil, nil, lockErr
			}
			defer releaseWrite()
		}
		res, err := deps.Workspace.ApplyPatch(in.WorkDir, in.Patch, in.DryRun)
		if err != nil {
			return nil, nil, err
		}
		if !in.DryRun {
			deps.Tasks.TouchActivity(in.WorkDir)
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "read_media",
		Description: "Read a raster image (PNG, JPEG, WebP, GIF) or audio file (WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM), up to 5 MiB, from either a workspace path ('path') or a DevContainer-internal path ('work_dir' + 'container_path', e.g. /tmp/shot.png). Automatically detects image vs audio from magic bytes and returns native MCP ImageContent or AudioContent.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ReadMediaInput) (*sdkmcp.CallToolResult, any, error) {
		wsPath := strings.TrimSpace(in.Path)
		containerPath := strings.TrimSpace(in.ContainerPath)
		if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
			return nil, nil, errors.New("provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
		}

		var (
			res *workspace.ReadMediaResult
			err error
		)
		if wsPath != "" {
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, wsPath); err != nil {
				return nil, nil, err
			}
			res, err = deps.Workspace.ReadMedia(wsPath)
			if err != nil {
				return nil, nil, err
			}
			deps.Tasks.TouchActivity(wsPath)
		} else {
			if err := authorizeContainerPathAccess(ctx, authz); err != nil {
				return nil, nil, err
			}
			if strings.TrimSpace(in.WorkDir) == "" {
				return nil, nil, errors.New("work_dir is required when container_path is provided")
			}
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
				return nil, nil, err
			}
			data, readErr := deps.Tasks.ReadContainerFile(ctx, in.WorkDir, containerPath, workspace.MaxReadMediaBytes)
			if readErr != nil {
				return nil, nil, readErr
			}
			mediaType, mimeType, valErr := workspace.ValidateMediaBytes(containerPath, data)
			if valErr != nil {
				return nil, nil, valErr
			}
			res = &workspace.ReadMediaResult{
				Path:      containerPath,
				Source:    "devcontainer",
				MediaType: mediaType,
				MIMEType:  mimeType,
				SizeBytes: int64(len(data)),
				Data:      data,
			}
		}

		metaJSON, err := json.Marshal(res)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal media metadata: %w", err)
		}
		var mediaContent sdkmcp.Content
		if res.MediaType == "audio" {
			mediaContent = &sdkmcp.AudioContent{
				Data:     res.Data,
				MIMEType: res.MIMEType,
			}
		} else {
			mediaContent = &sdkmcp.ImageContent{
				Data:     res.Data,
				MIMEType: res.MIMEType,
			}
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.TextContent{Text: string(metaJSON)},
				mediaContent,
			},
		}, nil, nil
	})

	inboxDir := strings.TrimSpace(assetsCfg.InboxDir)
	outboxDir := strings.TrimSpace(assetsCfg.OutboxDir)

	if inboxDir != "" || outboxDir != "" {
		maxImportBytes := assetsCfg.MaxImportBytes
		maxExportBytes := assetsCfg.MaxExportBytes

		hasInboxSync := inboxDir != "" && strings.TrimSpace(assetsCfg.SyncURL) != ""
		hasOutboxSync := outboxDir != "" && strings.TrimSpace(assetsCfg.OutboxSyncURL) != ""

		var inboxSyncOpts workspace.SyncInboxOptions
		if hasInboxSync {
			inboxSyncOpts = workspace.SyncInboxOptions{
				URL:              assetsCfg.SyncURL,
				StatusURL:        assetsCfg.SyncStatusURL,
				Payload:          assetsCfg.SyncPayload,
				BasicAuthUser:    assetsCfg.SyncBasicAuthUser,
				BasicAuthPassEnv: assetsCfg.SyncBasicAuthPassEnv,
				BearerTokenEnv:   assetsCfg.SyncBearerTokenEnv,
				Timeout:          assetsCfg.SyncTimeout.Duration,
			}
		}
		var outboxSyncOpts workspace.SyncInboxOptions
		if hasOutboxSync {
			outboxStatusURL := strings.TrimSpace(assetsCfg.OutboxSyncStatusURL)
			if outboxStatusURL == "" {
				outboxStatusURL = strings.TrimSpace(assetsCfg.SyncStatusURL)
			}
			outboxBasicUser := strings.TrimSpace(assetsCfg.OutboxSyncBasicAuthUser)
			outboxBasicPassEnv := strings.TrimSpace(assetsCfg.OutboxSyncBasicAuthPassEnv)
			outboxBearerEnv := strings.TrimSpace(assetsCfg.OutboxSyncBearerTokenEnv)
			if outboxBasicUser == "" && outboxBearerEnv == "" {
				outboxBasicUser = strings.TrimSpace(assetsCfg.SyncBasicAuthUser)
				outboxBasicPassEnv = strings.TrimSpace(assetsCfg.SyncBasicAuthPassEnv)
				outboxBearerEnv = strings.TrimSpace(assetsCfg.SyncBearerTokenEnv)
			}
			outboxSyncOpts = workspace.SyncInboxOptions{
				URL:              assetsCfg.OutboxSyncURL,
				StatusURL:        outboxStatusURL,
				Payload:          assetsCfg.OutboxSyncPayload,
				BasicAuthUser:    outboxBasicUser,
				BasicAuthPassEnv: outboxBasicPassEnv,
				BearerTokenEnv:   outboxBearerEnv,
				Timeout:          assetsCfg.OutboxSyncTimeout.Duration,
			}
		}

		enabledActions := []string{"list", "import"}
		if outboxDir != "" {
			enabledActions = append(enabledActions, "export")
		}
		if hasInboxSync || hasOutboxSync {
			enabledActions = append(enabledActions, "sync")
		}
		assetsDesc := fmt.Sprintf("Manage the shared assets space (enabled actions: %s). Use action=list to browse the read-only inbox (and virtual outbox/ prefix when enabled), action=import to copy a file into a repository, action=export to copy a repo file into the shared outbox (requires allow_shared_space_write), and action=sync (target=inbox|outbox) to trigger or poll external sidecar synchronization.", strings.Join(enabledActions, ", "))

		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "shared_assets",
			Description: assetsDesc,
		}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SharedAssetsInput) (*sdkmcp.CallToolResult, any, error) {
			action := strings.ToLower(strings.TrimSpace(in.Action))
			switch action {
			case "list":
				//Why: The shared assets inbox/outbox is intentionally a global cross-repo exchange
				// space (verified by TestOutboxRBACCrossRepoAndAsyncSyncEndToEnd); allowed_projects
				// gates import/export repository targets, while admins who want to hide shared-space
				// listings from a specific client can exclude "shared_assets" via denied_tools.
				res, err := deps.Workspace.ListSharedAssets(inboxDir, outboxDir, in.SubDir, in.MaxDepth, in.MaxEntries)
				if err != nil {
					return nil, nil, err
				}
				return jsonToolResult(res)

			case "import":
				if err := authorizeWriteAction(ctx, authz, "shared_assets(action=import)"); err != nil {
					return nil, nil, err
				}
				if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Dest); err != nil {
					return nil, nil, err
				}
				releaseWrite, lockErr := deps.Tasks.BeginRepoWriteActivityContext(ctx, in.Dest)
				if lockErr != nil {
					return nil, nil, lockErr
				}
				defer releaseWrite()
				res, err := deps.Workspace.ImportAssetFromShared(inboxDir, outboxDir, in.Source, in.Dest, maxImportBytes, in.Overwrite)
				if err != nil {
					return nil, nil, err
				}
				deps.Tasks.TouchActivity(in.Dest)
				return jsonToolResult(res)

			case "export":
				if err := authorizeSharedSpaceWrite(ctx, authz, "shared_assets(action=export)"); err != nil {
					return nil, nil, err
				}
				if outboxDir == "" {
					return nil, nil, errors.New("shared assets outbox is not configured (assets.outbox_dir is empty)")
				}
				if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Source); err != nil {
					return nil, nil, err
				}
				res, err := deps.Workspace.ExportAsset(outboxDir, in.Source, in.Dest, maxExportBytes, in.Overwrite)
				if err != nil {
					return nil, nil, err
				}
				deps.Tasks.TouchActivity(in.Source)
				return jsonToolResult(res)

			case "sync":
				target := strings.ToLower(strings.TrimSpace(in.Target))
				if target == "" {
					target = "inbox"
				}
				switch target {
				case "inbox":
					if err := authorizeWriteAction(ctx, authz, "shared_assets(action=sync, target=inbox)"); err != nil {
						return nil, nil, err
					}
					if !hasInboxSync {
						return nil, nil, errors.New("shared assets inbox sync is not configured (assets.sync_url is empty)")
					}
					opts := inboxSyncOpts
					opts.JobID = in.JobID
					res, err := workspace.SyncInbox(ctx, opts)
					if err != nil {
						return nil, nil, err
					}
					return jsonToolResult(res)

				case "outbox":
					if err := authorizeSharedSpaceWrite(ctx, authz, "shared_assets(action=sync, target=outbox)"); err != nil {
						return nil, nil, err
					}
					if !hasOutboxSync {
						return nil, nil, errors.New("shared assets outbox sync is not configured (assets.outbox_sync_url is empty)")
					}
					opts := outboxSyncOpts
					opts.JobID = in.JobID
					res, err := workspace.SyncInbox(ctx, opts)
					if err != nil {
						return nil, nil, err
					}
					return jsonToolResult(res)

				default:
					return nil, nil, fmt.Errorf("invalid shared_assets sync target %q (must be inbox or outbox)", in.Target)
				}

			default:
				return nil, nil, fmt.Errorf("invalid shared_assets action %q (must be list, import, export, or sync)", in.Action)
			}
		})
	}

	if deps.Preview != nil {
		previewSvc := deps.Preview
		readPreviewArtifact := func(ctx context.Context, rawPath, rawWorkDir, rawContainerPath, rawFilename string) (string, []byte, string, error) {
			wsPath := strings.TrimSpace(rawPath)
			containerPath := strings.TrimSpace(rawContainerPath)
			if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
				return "", nil, "", errors.New("provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
			}
			var (
				filename string
				data     []byte
				source   string
				err      error
			)
			if wsPath != "" {
				if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, wsPath); err != nil {
					return "", nil, "", err
				}
				filename, data, err = deps.Workspace.ReadFileBytes(wsPath, previewSvc.MaxFileBytes())
				if err != nil {
					return "", nil, "", err
				}
				deps.Tasks.TouchActivity(wsPath)
				source = "workspace"
			} else {
				if strings.TrimSpace(rawWorkDir) == "" {
					return "", nil, "", errors.New("work_dir is required when container_path is provided")
				}
				if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, rawWorkDir); err != nil {
					return "", nil, "", err
				}
				if err := authorizeContainerPathAccess(ctx, authz); err != nil {
					return "", nil, "", err
				}
				data, err = deps.Tasks.ReadContainerFile(ctx, rawWorkDir, containerPath, previewSvc.MaxFileBytes())
				if err != nil {
					return "", nil, "", err
				}
				filename = path.Base(containerPath)
				source = "devcontainer"
			}
			if override := strings.TrimSpace(rawFilename); override != "" {
				filename = override
			}
			return filename, data, source, nil
		}

		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "create_preview_link",
			Description: "Generate a short-lived HMAC-signed HTTPS preview/download URL for a single evaluation artifact ('path' or 'work_dir'+'container_path') or a zero-CDN side-by-side comparison gallery ('items', up to 20 images/audio/video/PDF/text artifacts) without polluting Git or the shared assets space.",
		}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in CreatePreviewLinkInput) (*sdkmcp.CallToolResult, any, error) {
			var ttl time.Duration
			if in.TTLMinutes > 0 {
				ttl = time.Duration(in.TTLMinutes) * time.Minute
			}
			clientID := security.OAuthClientIDFromContext(ctx)

			if len(in.Items) > 0 {
				if strings.TrimSpace(in.Path) != "" || strings.TrimSpace(in.ContainerPath) != "" {
					return nil, nil, errors.New("items is mutually exclusive with top-level path and container_path")
				}
				if len(in.Items) > preview.MaxGalleryItems {
					return nil, nil, fmt.Errorf("items has %d entries, exceeding maximum of %d", len(in.Items), preview.MaxGalleryItems)
				}
				galleryInputs := make([]preview.GalleryItemInput, 0, len(in.Items))
				maxTotalBytes := previewSvc.MaxGalleryTotalBytes()
				var totalBytes int64
				for _, item := range in.Items {
					fname, data, src, err := readPreviewArtifact(ctx, item.Path, item.WorkDir, item.ContainerPath, item.Filename)
					if err != nil {
						return nil, nil, err
					}
					totalBytes += int64(len(data))
					if totalBytes > maxTotalBytes {
						return nil, nil, fmt.Errorf("gallery total size %d exceeds maximum allowed %d bytes", totalBytes, maxTotalBytes)
					}
					galleryInputs = append(galleryInputs, preview.GalleryItemInput{
						Filename: fname,
						Label:    item.Label,
						Data:     data,
						Source:   src,
					})
				}
				res, err := previewSvc.CreateGallery(ctx, in.Title, galleryInputs, ttl, clientID)
				if err != nil {
					return nil, nil, err
				}
				return jsonToolResult(res)
			}

			filename, data, source, err := readPreviewArtifact(ctx, in.Path, in.WorkDir, in.ContainerPath, in.Filename)
			if err != nil {
				return nil, nil, err
			}
			res, err := previewSvc.Create(ctx, filename, data, ttl, clientID, source)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)
		})
	}

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "search_code",
		Description: "Search text files in a repository directory using a regular expression pattern (accepts dot-free workspace alias ws_... or canonical path).",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SearchCodeInput) (*sdkmcp.CallToolResult, any, error) {
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Dir); err != nil {
			return nil, nil, err
		}
		matches, err := deps.Workspace.SearchCodeContext(ctx, in.Dir, in.Pattern, in.MaxResults)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Dir)
		return jsonToolResult(map[string]any{"matches": matches})
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "git_workflow",
		Description: "Strongly-typed control-plane Git workflow tool (reusing control-plane credentials and safe.directory). Read-only actions: status, diff, log, show, branch_list, tag_list, rev_parse. Write-gated actions: clone (URL-free provider+owner+repo, optional background=true), switch, branch_create, branch_delete, add, commit (with git_commit_policy), restore, reset (soft/mixed only), stash, merge, cherry_pick, revert, tag_create, rm, mv, fetch, pull (--no-rebase/--ff-only), push (origin only, no --force). Permanently bans git rebase.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in GitWorkflowInput) (*sdkmcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if action == "" {
			return nil, nil, errors.New("git_workflow requires non-empty action")
		}
		if !task.IsGitWorkflowReadOnlyAction(action) {
			if err := authorizeWriteAction(ctx, authz, "git_workflow(action="+action+")"); err != nil {
				return nil, nil, err
			}
		}
		switch action {
		case "status":
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
				return nil, nil, err
			}
			res, err := deps.Workspace.GitStatus(ctx, in.WorkDir)
			if err != nil {
				if errors.Is(err, exec.ErrNotFound) {
					deps.Tasks.NotifyMissingTool("git_workflow", in.WorkDir, "git", err)
				}
				return nil, nil, err
			}
			deps.Tasks.TouchActivity(in.WorkDir)
			return jsonToolResult(res)

		case "clone":
			cloneOpts := cloneOptionsFromConfig(deps.Config, task.CloneRepoOptions{
				URL:        in.URL,
				Provider:   in.Provider,
				Host:       in.Host,
				Owner:      in.Owner,
				Repo:       in.Repo,
				Protocol:   in.Protocol,
				Branch:     in.Branch,
				Depth:      in.Depth,
				Timeout:    time.Duration(in.TimeoutSec) * time.Second,
				Background: in.Background,
			})
			if projID, resolveErr := task.ResolveCloneProjectID(cloneOpts); resolveErr != nil {
				return nil, nil, resolveErr
			} else if err := authorizeProjectID(ctx, authz, projID); err != nil {
				return nil, nil, err
			}
			res, err := deps.Tasks.CloneRepoWithOptions(ctx, cloneOpts)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)

		default:
			proj, err := deps.Workspace.ResolveProject(in.Project)
			if err != nil {
				return nil, nil, err
			}
			if proj != "" {
				if err := authorizeProjectID(ctx, authz, proj); err != nil {
					return nil, nil, err
				}
			}
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
				return nil, nil, err
			}
			res, err := deps.Tasks.RunGitWorkflow(ctx, task.GitWorkflowRequest{
				Action:      action,
				Project:     proj,
				WorkDir:     in.WorkDir,
				TimeoutSec:  in.TimeoutSec,
				Ref:         in.Ref,
				BaseRef:     in.BaseRef,
				HeadRef:     in.HeadRef,
				Staged:      in.Staged,
				StatOnly:    in.StatOnly,
				NameOnly:    in.NameOnly,
				Limit:       in.Limit,
				Oneline:     in.Oneline,
				Short:       in.Short,
				Paths:       in.Paths,
				All:         in.All,
				Destination: in.Destination,
				Branch:      in.Branch,
				StartPoint:  in.StartPoint,
				Tag:         in.Tag,
				Message:     in.Message,
				NoFF:        in.NoFF,
				FFOnly:      in.FFOnly,
				Force:       in.Force,
				SetUpstream: in.SetUpstream,
				Tags:        in.Tags,
				Prune:       in.Prune,
				StashAction: in.StashAction,
				StashRef:    in.StashRef,
				ResetMode:   in.ResetMode,
				Commit:      in.Commit,
				NoCommit:    in.NoCommit,
			})
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)
		}
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "run_bash",
		Description: "Run a short bash script synchronously inside a repository (accepts dot-free workspace alias ws_...; routed into DevContainer when configured). Default timeout is 30s (hard cap default 45s to stay within MCP host RPC limits); for commands expected to take >15-20s (clones, installs, builds, long tests), use start_bg instead. Direct invocation of gh or tea is forbidden here; use forge_workflow.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunCommandInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := deps.Workspace.ResolveProject(in.Project)
		if err != nil {
			return nil, nil, err
		}
		if proj != "" {
			if err := authorizeProjectID(ctx, authz, proj); err != nil {
				return nil, nil, err
			}
		}
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.RunBash(ctx, proj, in.WorkDir, in.Script, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "run_python",
		Description: "Run a short Python 3 script synchronously on the control plane (always outside DevContainer; accepts dot-free workspace alias ws_...). Default timeout is 30s (hard cap default 45s); use start_bg for operations expected to take >15-20s.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunCommandInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := deps.Workspace.ResolveProject(in.Project)
		if err != nil {
			return nil, nil, err
		}
		if proj != "" {
			if err := authorizeProjectID(ctx, authz, proj); err != nil {
				return nil, nil, err
			}
		}
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.RunPython(ctx, proj, in.WorkDir, in.Script, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "forge_workflow",
		Description: "Unified strongly-typed GitHub (gh) / Gitea (tea) workflow tool (repo-locked, zero raw CLI args). Read-only actions: list_milestones, list_issues, verify_gate, pr_list, pr_view, pr_checks, issue_view, run_list, run_view, release_list, release_view, auth_status. Write-gated actions: create_milestone, create_issue (with structured checkpoints), check_item (tiered evidence verification), create_release (bilingual zh+en release notes), pr_create (with linked-issue PR gate), pr_comment, pr_edit, pr_merge (merge/squash only, no rebase, with full checkpoint PR gate), issue_comment, issue_edit, issue_close.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ForgeWorkflowInput) (*sdkmcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		if !task.IsForgeWorkflowReadOnlyAction(action) {
			if err := authorizeWriteAction(ctx, authz, "forge_workflow(action="+action+")"); err != nil {
				return nil, nil, err
			}
		}
		proj, err := deps.Workspace.ResolveProject(in.Project)
		if err != nil {
			return nil, nil, err
		}
		if proj != "" {
			if err := authorizeProjectID(ctx, authz, proj); err != nil {
				return nil, nil, err
			}
		}
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.RunForgeWorkflow(ctx, task.ForgeWorkflowRequest{
			Action:         action,
			Project:        proj,
			WorkDir:        in.WorkDir,
			Platform:       in.Platform,
			Title:          in.Title,
			Description:    in.Description,
			DueOn:          in.DueOn,
			State:          in.State,
			Limit:          in.Limit,
			Background:     in.Background,
			Scope:          in.Scope,
			Invariants:     in.Invariants,
			Checkpoints:    in.Checkpoints,
			Milestone:      in.Milestone,
			Labels:         in.Labels,
			IssueNumber:    in.IssueNumber,
			ItemIndex:      in.ItemIndex,
			ItemMatch:      in.ItemMatch,
			EvidenceID:     in.EvidenceID,
			Note:           in.Note,
			EvidenceSource: in.EvidenceSource,
			Tag:            in.Tag,
			Target:         in.Target,
			Draft:          in.Draft,
			Prerelease:     in.Prerelease,
			DryRun:         in.DryRun,
			ZH:             in.ZH,
			EN:             in.EN,
			PRNumber:       in.PRNumber,
			Body:           in.Body,
			Base:           in.Base,
			Head:           in.Head,
			AddLabels:      in.AddLabels,
			RemoveLabels:   in.RemoveLabels,
			MergeMethod:    in.MergeMethod,
			DeleteBranch:   in.DeleteBranch,
			Reason:         in.Reason,
			Branch:         in.Branch,
			Workflow:       in.Workflow,
			RunID:          in.RunID,
			LogFailed:      in.LogFailed,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "start_bg",
		Description: "Start a long-running shell command in the background inside a repository (accepts dot-free workspace alias ws_...) with its own process group and persistent log file. Use for operations expected to take >15-20s. Direct invocation of gh or tea is forbidden here; use forge_workflow.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in StartBGInput) (*sdkmcp.CallToolResult, any, error) {
		proj, err := deps.Workspace.ResolveProject(in.Project)
		if err != nil {
			return nil, nil, err
		}
		if proj != "" {
			if err := authorizeProjectID(ctx, authz, proj); err != nil {
				return nil, nil, err
			}
		}
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.StartBG(proj, in.WorkDir, in.Command, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "bg_task",
		Description: "Inspect, wait/poll, or terminate background tasks. Use action=list to list tracked tasks; action=wait to wait up to wait_timeout_sec (defaults to server execution.default_bg_wait_timeout [25s], smoothly clamped to execution.max_bg_wait_timeout [60s] and optional per-client max_bg_wait_timeout; set wait_timeout_sec=0 for immediate non-blocking poll; emits MCP notifications/progress heartbeats when a progressToken is supplied) and read incremental output (pass next_offset on subsequent calls; strips ANSI/CR by default unless raw_output=true); action=kill to terminate a running task and its process group (requires write capability).",
	}, func(ctx context.Context, req *sdkmcp.CallToolRequest, in BGTaskInput) (*sdkmcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		switch action {
		case "list":
			tasks := deps.Tasks.ListBG()
			if clientID := security.OAuthClientIDFromContext(ctx); clientID != "" && authz.Enabled() {
				filtered := make([]task.BGTaskInfo, 0, len(tasks))
				for _, item := range tasks {
					if authz.AllowProject(clientID, item.Project) {
						filtered = append(filtered, item)
					}
				}
				tasks = filtered
			}
			return jsonToolResult(map[string]any{"tasks": tasks})

		case "wait":
			authFn := func(project string) error {
				return authorizeProjectID(ctx, authz, project)
			}
			var (
				res *task.PollResult
				err error
			)
			if in.WaitTimeoutSec != nil && *in.WaitTimeoutSec < 0 {
				return nil, nil, errors.New("wait_timeout_sec must be >= 0")
			}
			if in.WaitTimeoutSec != nil && *in.WaitTimeoutSec == 0 {
				res, err = deps.Tasks.PollBGAuthorized(in.ID, in.Offset, in.MaxBytes, authFn)
			} else {
				var waitDur time.Duration
				if in.WaitTimeoutSec != nil {
					waitDur = time.Duration(*in.WaitTimeoutSec) * time.Second
				}
				opts := task.WaitBGOptions{
					WaitTimeout:     waitDur,
					MaxWaitOverride: authz.MaxBGWaitTimeout(security.OAuthClientIDFromContext(ctx)),
					Authorize:       authFn,
				}
				var progressToken any
				if req != nil && req.Params != nil {
					progressToken = req.Params.GetProgressToken()
				}
				if progressToken != nil && req != nil && req.Session != nil {
					opts.OnProgress = func(notifyParentCtx context.Context, ev task.WaitProgressEvent) {
						remaining := ev.WaitLimit - ev.Elapsed
						if remaining <= 0 {
							return
						}
						timeout := 2 * time.Second
						if remaining < timeout {
							timeout = remaining
						}
						notifyCtx, cancel := context.WithTimeout(notifyParentCtx, timeout)
						defer cancel()
						_ = req.Session.NotifyProgress(notifyCtx, &sdkmcp.ProgressNotificationParams{
							ProgressToken: progressToken,
							Progress:      ev.Elapsed.Seconds(),
							Total:         ev.WaitLimit.Seconds(),
							Message:       fmt.Sprintf("waiting for %s (%s, %.0fs/%.0fs)", ev.TaskID, ev.Status, ev.Elapsed.Seconds(), ev.WaitLimit.Seconds()),
						})
					}
				}
				res, err = deps.Tasks.WaitBGWithOptions(ctx, in.ID, in.Offset, in.MaxBytes, opts)
			}
			if err != nil {
				return nil, nil, err
			}
			if !in.RawOutput {
				res.Output = security.CleanTerminalOutput(res.Output)
			}
			return jsonToolResult(res)

		case "kill":
			if err := authorizeWriteAction(ctx, authz, "bg_task(action=kill)"); err != nil {
				return nil, nil, err
			}
			authFn := func(project string) error {
				return authorizeProjectID(ctx, authz, project)
			}
			res, err := deps.Tasks.KillBGAuthorized(in.ID, authFn)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)

		default:
			return nil, nil, fmt.Errorf("invalid bg_task action %q (must be list, wait, or kill)", in.Action)
		}
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "runtime_ops",
		Description: "Remote control-plane self-observability and safe whitelisted garbage collection. Use action=diagnostics (read-only) to inspect cgroup v2/v1 PIDs/CPU/memory watermarks, goroutines, zombies, task logs, orphan review worktrees, and sidecar health. Use action=gc (write-gated, dry_run defaults to true) to preview or reclaim idle_devcontainers, orphan_review_worktrees, expired_logs, or docker_dangling.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RuntimeOpsInput) (*sdkmcp.CallToolResult, any, error) {
		action := strings.ToLower(strings.TrimSpace(in.Action))
		switch action {
		case "diagnostics":
			if authz != nil && authz.Enabled() {
				clientID := security.OAuthClientIDFromContext(ctx)
				if clientID != "" && authz.HasProjectRestriction(clientID) {
					markAuditDenied(ctx)
					return nil, nil, fmt.Errorf("%w: client %q has allowed_projects restrictions and cannot run global runtime_ops(action=diagnostics)", errAccessDenied, clientID)
				}
			}
			opts := task.DiagnosticsOptions{
				HasRcloneSync: strings.TrimSpace(assetsCfg.SyncURL) != "" || strings.TrimSpace(assetsCfg.OutboxSyncURL) != "",
			}
			if deps.Preview != nil {
				opts.CheckPreview = deps.Preview.Ping
			}
			res := deps.Tasks.CollectRuntimeDiagnostics(ctx, opts)
			return jsonToolResult(res)

		case "gc":
			if err := authorizeWriteAction(ctx, authz, "runtime_ops(action=gc)"); err != nil {
				return nil, nil, err
			}
			if authz != nil && authz.Enabled() {
				clientID := security.OAuthClientIDFromContext(ctx)
				if clientID != "" && authz.HasProjectRestriction(clientID) {
					markAuditDenied(ctx)
					return nil, nil, fmt.Errorf("%w: client %q has allowed_projects restrictions and cannot run global runtime_ops(action=gc)", errAccessDenied, clientID)
				}
			}
			dryRun := true
			if in.DryRun != nil {
				dryRun = *in.DryRun
			}
			var idleTTL time.Duration
			if deps.Config != nil {
				idleTTL = deps.Config.Runtime.DevContainerIdleTTL.Duration
			}
			res, err := deps.Tasks.RunRuntimeGC(ctx, in.Scopes, dryRun, idleTTL)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)

		default:
			return nil, nil, fmt.Errorf("invalid runtime_ops action %q (must be diagnostics or gc)", in.Action)
		}
	})

	registerReviewCodeTool(srv, deps, authz)
	registerDispatchSubagentTool(srv, deps, authz)

	return srv, nil
}

// NewHTTPHandler mounts the stateless Streamable HTTP MCP handler behind the configured
// authentication middleware, along with OAuth 2.0 metadata/endpoints and an unauthenticated
// health check endpoint.
func NewHTTPHandler(deps Dependencies) (http.Handler, error) {
	if deps.Config == nil || deps.Auth == nil {
		return nil, errors.New("config and auth verifier are required")
	}
	srv, err := NewServer(deps)
	if err != nil {
		return nil, err
	}

	allowedHosts := deps.Config.Server.AllowedHosts
	mcpHandler := sdkmcp.NewStreamableHTTPHandler(func(_ *http.Request) *sdkmcp.Server {
		return srv
	}, &sdkmcp.StreamableHTTPOptions{
		Stateless: true,
		// Host allowlist enforcement is applied uniformly to all HTTP routes
		// (including loopback-only enforcement when allowed_hosts is empty)
		// by hostAllowlistMiddleware below.
		DisableLocalhostProtection: true,
	})

	mcpPath := deps.Config.Server.MCPPath
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}
	healthPath := deps.Config.Server.HealthPath
	if healthPath == "" {
		healthPath = "/healthz"
	}
	ver := deps.Version
	if ver == "" {
		ver = "dev"
	}

	mux := http.NewServeMux()
	registerIconRoutes(mux)
	mux.HandleFunc(healthPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": ver,
		})
	})

	authMode := strings.ToLower(strings.TrimSpace(deps.Config.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	if !deps.Config.Auth.LocalDevBypass && (authMode == "oauth" || authMode == "both") {
		mcpNorm := strings.TrimRight(mcpPath, "/")
		if mcpNorm == "" {
			mcpNorm = "/"
		}
		prHandler := oauthProtectedResourceHandler(deps.Config.Auth.OAuth, mcpPath)
		mux.Handle("/.well-known/oauth-protected-resource", prHandler)
		//Why: Match validateServerEndpointPaths normalization so trailing slashes on mcp_path cannot diverge from reserved-route checks.
		if mcpNorm != "/" {
			mux.Handle("/.well-known/oauth-protected-resource"+mcpNorm, prHandler)
		}
		if deps.OAuthServer != nil {
			mux.Handle("/.well-known/oauth-authorization-server", deps.OAuthServer.AuthorizationServerMetadataHandler())
			mux.Handle("/oauth/authorize", deps.OAuthServer.AuthorizeHandler())
			mux.Handle("/oauth/token", deps.OAuthServer.TokenHandler())
		}
	}

	if deps.Preview != nil {
		mux.Handle(preview.URLPathPrefix, deps.Preview.HTTPHandler())
	}

	if deps.Subagent != nil && deps.Config.Subagent.ReviewHTTP.Enabled {
		reviewHandler, revErr := NewReviewHTTPHandler(deps)
		if revErr != nil {
			return nil, revErr
		}
		reviewPath := strings.TrimSpace(deps.Config.Subagent.ReviewHTTP.Path)
		if reviewPath == "" {
			reviewPath = "/v1/review"
		}
		mux.Handle(reviewPath, reviewHandler)
	}

	authz, authzErr := resolveAuthorizer(deps)
	if authzErr != nil {
		return nil, authzErr
	}
	registerTasksUIRoutes(mux, deps, authz)

	mux.Handle(mcpPath, deps.Auth.Middleware(mcpHandler))

	return hostAllowlistMiddleware(allowedHosts, healthPath, mux), nil
}

type oauthProtectedResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ScopesSupported        []string `json:"scopes_supported,omitempty"`
}

func oauthProtectedResourceHandler(oauth config.OAuthConfig, mcpPath string) http.Handler {
	publicBase := strings.TrimRight(strings.TrimSpace(oauth.PublicURL), "/")
	provider := strings.ToLower(strings.TrimSpace(oauth.Provider))
	if provider == "" {
		provider = "builtin"
	}
	authServer := publicBase
	if provider == "external" {
		authServer = strings.TrimRight(strings.TrimSpace(oauth.Issuer), "/")
	}
	meta := oauthProtectedResourceMetadata{
		Resource:               publicBase + mcpPath,
		AuthorizationServers:   []string{authServer},
		BearerMethodsSupported: []string{"header"},
		ScopesSupported:        oauth.ScopesSupported,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_ = json.NewEncoder(w).Encode(meta)
		}
	})
}

func hostAllowlistMiddleware(allowedHosts []string, healthPath string, next http.Handler) http.Handler {
	normalized := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		trimmed := strings.ToLower(strings.TrimSpace(h))
		if trimmed != "" {
			normalized[trimmed] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if isHostAllowed(r.Host, normalized) {
			next.ServeHTTP(w, r)
			return
		}
		// Preserve local container/systemd health probes (e.g. http://127.0.0.1:8080/healthz)
		// when server.allowed_hosts is explicitly configured for a public domain.
		if healthPath != "" && r.URL.Path == healthPath && (r.Method == http.MethodGet || r.Method == http.MethodHead) && isHostAllowed(r.Host, nil) {
			next.ServeHTTP(w, r)
			return
		}
		http.Error(w, fmt.Sprintf("Forbidden: invalid Host header %q", r.Host), http.StatusForbidden)
	})
}

func isHostAllowed(rawHost string, allowed map[string]struct{}) bool {
	trimmed := strings.ToLower(strings.TrimSpace(rawHost))
	if trimmed == "" {
		return false
	}
	hostname := trimmed
	if h, _, err := net.SplitHostPort(trimmed); err == nil {
		hostname = strings.ToLower(strings.TrimSpace(h))
	} else {
		hostname = strings.Trim(hostname, "[]")
	}

	if len(allowed) == 0 {
		return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
	}
	if _, ok := allowed[trimmed]; ok {
		return true
	}
	_, ok := allowed[hostname]
	return ok
}

func jsonToolResult(v any) (*sdkmcp.CallToolResult, any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal tool result: %w", err)
	}
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: string(b)},
		},
	}, nil, nil
}

func cloneOptionsFromConfig(cfg *config.Config, opts task.CloneRepoOptions) task.CloneRepoOptions {
	if cfg == nil {
		return opts
	}
	opts.HostAliases = cfg.Workspace.HostAliases
	opts.AllowedCloneHosts = append(opts.AllowedCloneHosts, cfg.Workspace.AllowedCloneHosts...)
	allowed, insecure := task.CloneHostsFromConfig(cfg.Credentials)
	opts.DerivedCloneHosts = append(opts.DerivedCloneHosts, allowed...)
	opts.InsecureCloneHosts = append(opts.InsecureCloneHosts, insecure...)
	return opts
}

func resolveAuthorizer(deps Dependencies) (*security.ClientAuthorizer, error) {
	if deps.Authorizer != nil {
		return deps.Authorizer, nil
	}
	return security.NewClientAuthorizerFromConfig(deps.Config)
}

func rbacReceivingMiddleware(authz *security.ClientAuthorizer) sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			clientID := security.OAuthClientIDFromContext(ctx)
			if clientID == "" {
				return next(ctx, method, req)
			}

			switch method {
			case "tools/list":
				res, err := next(ctx, method, req)
				if err != nil {
					return nil, err
				}
				listRes, ok := res.(*sdkmcp.ListToolsResult)
				if !ok || listRes == nil {
					return res, nil
				}
				filtered := make([]*sdkmcp.Tool, 0, len(listRes.Tools))
				for _, t := range listRes.Tools {
					if t != nil && authz.AllowTool(clientID, t.Name) {
						filtered = append(filtered, t)
					}
				}
				cloned := *listRes
				cloned.Tools = filtered
				return &cloned, nil

			case "tools/call":
				if req == nil || req.GetParams() == nil {
					markAuditDenied(ctx)
					return nil, fmt.Errorf("%w: missing tool call parameters", errAccessDenied)
				}
				params, ok := req.GetParams().(*sdkmcp.CallToolParamsRaw)
				if !ok || params == nil || strings.TrimSpace(params.Name) == "" {
					markAuditDenied(ctx)
					return nil, fmt.Errorf("%w: missing tool name", errAccessDenied)
				}
				if !authz.AllowTool(clientID, params.Name) {
					markAuditDenied(ctx)
					return nil, fmt.Errorf("%w: client %q is not permitted to call tool %q", errAccessDenied, clientID, params.Name)
				}
			}

			return next(ctx, method, req)
		}
	}
}

func authorizeProjectID(ctx context.Context, authz *security.ClientAuthorizer, projectID string) error {
	if isCanonicalProjectID(projectID) {
		setAuditProject(ctx, projectID)
	}
	if !authz.Enabled() {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	if clientID == "" {
		return nil
	}
	if strings.TrimSpace(projectID) == "" {
		if authz.HasProjectRestriction(clientID) {
			markAuditDenied(ctx)
			return fmt.Errorf("%w: client %q must target an allowed <host>/<owner>/<repo> project", errAccessDenied, clientID)
		}
		return nil
	}
	if !authz.AllowProject(clientID, projectID) {
		markAuditDenied(ctx)
		return fmt.Errorf("%w: client %q is not permitted to access project %q", errAccessDenied, clientID, projectID)
	}
	return nil
}

// authorizeContainerPathAccess requires a write-capable (run_bash) client before
// reading arbitrary paths inside a DevContainer outside the workspace repository.
func authorizeContainerPathAccess(ctx context.Context, authz *security.ClientAuthorizer) error {
	if authz == nil || !authz.Enabled() || authz.AuthorizeTool(ctx, "run_bash") {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q requires run_bash capability to read container_path outside the workspace", errAccessDenied, clientID)
}

// authorizeWriteAction requires a write-capable client for mutating actions on consolidated
// tools that are otherwise visible to read-only clients (e.g. bg_task kill, shared_assets import/sync).
func authorizeWriteAction(ctx context.Context, authz *security.ClientAuthorizer, action string) error {
	if authz == nil || !authz.Enabled() || authz.AuthorizeWrite(ctx) {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q is not permitted to perform write action %s", errAccessDenied, clientID, action)
}

// authorizeSharedSpaceWrite requires explicit allow_shared_space_write=true for
// shared-space write/upload actions (shared_assets export and sync target=outbox).
func authorizeSharedSpaceWrite(ctx context.Context, authz *security.ClientAuthorizer, action string) error {
	if authz == nil || !authz.Enabled() || authz.AuthorizeSharedSpaceWrite(ctx) {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q requires allow_shared_space_write=true for %s", errAccessDenied, clientID, action)
}

func authorizeWorkspacePath(ctx context.Context, authz *security.ClientAuthorizer, ws *workspace.Service, target string) error {
	if !authz.Enabled() {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	if clientID == "" || !authz.HasProjectRestriction(clientID) {
		return nil
	}
	projID, err := ws.ResolvePathProject(target)
	if err != nil {
		return err
	}
	return authorizeProjectID(ctx, authz, projID)
}
