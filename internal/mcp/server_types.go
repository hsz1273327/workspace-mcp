package mcp

import (
	"log/slog"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

// Dependencies bundles all services required to wire the MCP HTTP server.
type Dependencies struct {
	Version         string
	Plan            *config.RuntimePlan
	Config          *config.Config
	Logger          *slog.Logger
	Auth            security.HTTPMiddleware
	InternalAuth    security.HTTPMiddleware
	OAuthServer     *security.BuiltinOAuthServer
	Authorizer      *security.ClientAuthorizer
	Workspace       *workspace.Service
	Tasks           *task.Manager
	Preview         *preview.Service
	Subagent        *subagent.Engine
	SideloadModules []SideloadModule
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
	Patch   string `json:"patch" jsonschema:"Standard Git unified diff patch (diff --git a/<path> b/<path> format, parsed natively by go-gitdiff) supporting single- or multi-file create (--- /dev/null), modify, and delete (+++ /dev/null) operations"`
	DryRun  bool   `json:"dry_run,omitempty" jsonschema:"If true, validate all hunks and return affected file summaries without modifying files on disk (default false)"`
}

// EditFileInput is the input schema for edit_file.
type EditFileInput struct {
	WorkDir string                        `json:"work_dir" jsonschema:"Target repository directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>"`
	Files   []workspace.EditFileOperation `json:"files" jsonschema:"Ordered list of atomic file operations (modify with ordered search-and-replace edits, create with content, or delete)"`
	DryRun  bool                          `json:"dry_run,omitempty" jsonschema:"If true, validate all operations and return affected file summaries without modifying files on disk (default false)"`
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
	Background bool   `json:"background,omitempty" jsonschema:"For action=clone, fetch, pull, or push: run as a background task returning task_id for bg_task(action=wait)"`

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
	Action          string                         `json:"action" jsonschema:"Workflow action. Read-only: list_milestones, list_issues, verify_gate, pr_list, pr_view, pr_checks, issue_view, run_list, run_view, release_list, release_view, auth_status. Write-gated: create_milestone, milestone_edit, milestone_close, create_issue, check_item, create_release, pr_create, pr_comment, pr_edit, pr_ready, pr_merge (merge/squash only, no rebase), issue_comment, issue_edit, issue_close, issue_reopen."`
	Project         string                         `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir         string                         `json:"work_dir" jsonschema:"Repository directory using dot-free workspace alias (ws_...) or canonical <host>/<owner>/<repo>"`
	Platform        string                         `json:"platform,omitempty" jsonschema:"Optional forge platform override: github or gitea (auto-detected from repository host when omitted)"`
	Title           string                         `json:"title,omitempty" jsonschema:"Title for create_milestone, milestone_edit, create_issue, create_release, pr_create, pr_edit, or issue_edit"`
	Description     string                         `json:"description,omitempty" jsonschema:"Goal description for create_milestone or milestone_edit"`
	DueOn           string                         `json:"due_on,omitempty" jsonschema:"Optional milestone due date (YYYY-MM-DD; for create_milestone or milestone_edit)"`
	MilestoneNumber int                            `json:"milestone_number,omitempty" jsonschema:"Target milestone number (for GitHub milestone_edit and milestone_close; use list_milestones to look up)"`
	State           string                         `json:"state,omitempty" jsonschema:"State filter for list_milestones, list_issues, and pr_list (open, closed, merged, all), or target state for milestone_edit (open, closed)"`
	Limit           int                            `json:"limit,omitempty" jsonschema:"Optional max items for list actions (default 30, max 100)"`
	Background      string                         `json:"background,omitempty" jsonschema:"Issue background section (for create_issue)"`
	Scope           string                         `json:"scope,omitempty" jsonschema:"Issue proposed scope section (for create_issue)"`
	Invariants      string                         `json:"invariants,omitempty" jsonschema:"Optional security/engineering invariants section (for create_issue)"`
	Checkpoints     []task.WorkflowCheckpointInput `json:"checkpoints,omitempty" jsonschema:"Structured checkpoints list [{kind: research|dev|test|docs|review|signoff, text: ...}] (for create_issue)"`
	Milestone       string                         `json:"milestone,omitempty" jsonschema:"Milestone title (for create_issue, issue_edit, list_issues filter, or Gitea milestone_edit/milestone_close)"`
	RemoveMilestone bool                           `json:"remove_milestone,omitempty" jsonschema:"Clear/unset the issue milestone (for GitHub issue_edit; mutually exclusive with milestone)"`
	Labels          []string                       `json:"labels,omitempty" jsonschema:"Optional label names (for create_issue, pr_create, or list_issues filter)"`
	IssueNumber     int                            `json:"issue_number,omitempty" jsonschema:"Target issue number (for check_item, verify_gate, issue_view, issue_comment, issue_edit, issue_close, issue_reopen)"`
	ItemIndex       int                            `json:"item_index,omitempty" jsonschema:"1-based checkpoint index to mark complete (for check_item)"`
	ItemMatch       string                         `json:"item_match,omitempty" jsonschema:"Substring matching a checkpoint item when item_index is omitted (for check_item)"`
	EvidenceID      string                         `json:"evidence_id,omitempty" jsonschema:"Optional control-plane task ID (e.g. rev-... or bg-...) or external CI/run reference verifying the checkpoint (for check_item)"`
	Note            string                         `json:"note,omitempty" jsonschema:"Traceable evidence note for research/dev/signoff or external checkpoints (for check_item; balanced parentheses allowed)"`
	EvidenceSource  string                         `json:"evidence_source,omitempty" jsonschema:"Evidence source for check_item: control_plane (default; verifies local start_bg/review_code/docs checks) or external (allows external CI/terminal evidence with required note or evidence_id, tagged as external)"`
	Tag             string                         `json:"tag,omitempty" jsonschema:"Semver release tag such as v0.5.0 (for create_release or release_view)"`
	Target          string                         `json:"target,omitempty" jsonschema:"Optional target branch or commit SHA (for create_release)"`
	Draft           bool                           `json:"draft,omitempty" jsonschema:"Create release or PR as draft (for create_release, or GitHub pr_create)"`
	Prerelease      bool                           `json:"prerelease,omitempty" jsonschema:"Mark release as prerelease (for create_release)"`
	DryRun          bool                           `json:"dry_run,omitempty" jsonschema:"Render and validate template without publishing (for create_issue and create_release)"`
	ZH              *task.ReleaseNotesLang         `json:"zh,omitempty" jsonschema:"Chinese release notes sections {behavior_changes, new_features, bug_fixes, improvements} (required for create_release)"`
	EN              *task.ReleaseNotesLang         `json:"en,omitempty" jsonschema:"English release notes sections {behavior_changes, new_features, bug_fixes, improvements} (required for create_release)"`
	PRNumber        int                            `json:"pr_number,omitempty" jsonschema:"Target pull request number (for pr_view, pr_comment, pr_edit, pr_ready, pr_merge, pr_checks)"`
	Body            string                         `json:"body,omitempty" jsonschema:"Body/comment text (for pr_create, pr_comment, pr_edit, issue_comment, issue_edit, issue_close, issue_reopen)"`
	Base            string                         `json:"base,omitempty" jsonschema:"Target base branch (for pr_create, pr_edit)"`
	Head            string                         `json:"head,omitempty" jsonschema:"Source head branch (for pr_create)"`
	AddLabels       []string                       `json:"add_labels,omitempty" jsonschema:"Labels to add (for pr_edit, issue_edit)"`
	RemoveLabels    []string                       `json:"remove_labels,omitempty" jsonschema:"Labels to remove (for pr_edit, issue_edit)"`
	MergeMethod     string                         `json:"merge_method,omitempty" jsonschema:"For pr_merge: merge or squash (default merge; rebase is permanently unsupported)"`
	DeleteBranch    bool                           `json:"delete_branch,omitempty" jsonschema:"For pr_merge (GitHub): delete remote head branch after merge"`
	Reason          string                         `json:"reason,omitempty" jsonschema:"For issue_close (GitHub): completed, not_planned, or duplicate"`
	DuplicateOf     int                            `json:"duplicate_of,omitempty" jsonschema:"For issue_close (GitHub, reason=duplicate): canonical issue number"`
	Branch          string                         `json:"branch,omitempty" jsonschema:"For run_list: filter CI runs by branch"`
	Workflow        string                         `json:"workflow,omitempty" jsonschema:"For run_list: filter CI runs by workflow file or name"`
	RunID           int64                          `json:"run_id,omitempty" jsonschema:"For run_view: numeric CI workflow run ID"`
	LogFailed       bool                           `json:"log_failed,omitempty" jsonschema:"For run_view: include failed step logs (--log-failed)"`
}

// StartBGInput is the input schema for start_bg.
type StartBGInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>/..."`
	Command    string `json:"command" jsonschema:"Shell command to run in the background"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional maximum lifetime in seconds"`
	Notify     *bool  `json:"notify,omitempty" jsonschema:"Optional per-task completion notification override: true forces notification even for short-lived tasks, false suppresses notifications, omitted uses server notification filter policy (default: always notify review/subagent/clone/git/devcontainer; notify bg/shell tasks only when duration >= min_bg_duration [30s])"`
}

// BGTaskInput is the input schema for bg_task.
type BGTaskInput struct {
	Action         string `json:"action" jsonschema:"Background task action: list (list all tracked tasks), wait (wait for completion or poll incremental output; set wait_timeout_sec=0 for immediate non-blocking poll), read_log (read or regex-search a tracked bg-* task log or spilled cli-*/sync-*/clone-* log by ID), or kill (terminate a running task and its process group)"`
	ID             string `json:"id,omitempty" jsonschema:"Task or log ID returned by start_bg, git_workflow(action=clone|fetch|pull|push, background=true), devcontainer_control(background=true), review_code, dispatch_subagent, or log_id from truncated sync/forge_workflow results (required for action=wait, action=read_log, and action=kill)"`
	Offset         int64  `json:"offset,omitempty" jsonschema:"Byte offset to read incremental output from (for action=wait and action=read_log)"`
	MaxBytes       int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes to return (default 32768, capped at 262144 for action=read_log; used by action=wait and action=read_log)"`
	TailBytes      int    `json:"tail_bytes,omitempty" jsonschema:"Read the last N bytes from the end of the task/log output instead of forward pagination from offset (for action=wait and action=read_log; mutually exclusive with offset > 0)"`
	Pattern        string `json:"pattern,omitempty" jsonschema:"Go RE2 regular expression to search within the log (for action=read_log; mutually exclusive with offset > 0 and tail_bytes > 0)"`
	ContextLines   *int   `json:"context_lines,omitempty" jsonschema:"Lines of context before and after each regex match (for action=read_log with pattern; default 3, max 20)"`
	MaxMatches     *int   `json:"max_matches,omitempty" jsonschema:"Maximum regex matches to return (for action=read_log with pattern; 0 or omitted defaults to 50, max 200)"`
	OutputMode     string `json:"output_mode,omitempty" jsonschema:"Output formatting mode for action=wait: default (incremental or tail output) or summary/rendered (compact rendered summary for review and subagent tasks stripping thinking_delta JSONL noise)"`
	WaitTimeoutSec *int   `json:"wait_timeout_sec,omitempty" jsonschema:"Seconds to wait for completion (for action=wait): 0 for immediate non-blocking poll, omitted uses server default (default 25s), clamped to server/per-client max_bg_wait_timeout (default 60s)"`
	RawOutput      bool   `json:"raw_output,omitempty" jsonschema:"If true, return raw bytes without stripping ANSI sequences or collapsing carriage-return progress bars (default false, for action=wait and action=read_log; set true for offset-consistent streaming when ANSI/CR sequences may span chunk boundaries)"`
}

// RuntimeOpsInput is the input schema for runtime_ops.
type RuntimeOpsInput struct {
	Action string   `json:"action" jsonschema:"Runtime operations action: diagnostics (read-only cgroup, goroutine, zombie, storage, and sidecar health summary) or gc (whitelisted safe garbage collection; requires write capability)"`
	DryRun *bool    `json:"dry_run,omitempty" jsonschema:"For action=gc: preview reclaimable items without deleting (default true; pass false to execute cleanup)"`
	Scopes []string `json:"scopes,omitempty" jsonschema:"For action=gc: whitelisted scopes to clean (idle_devcontainers, orphan_review_worktrees, expired_logs, docker_dangling; defaults to first three)"`
}
