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

// CloneRepoInput is the input schema for clone_repo.
type CloneRepoInput struct {
	Provider   string `json:"provider,omitempty" jsonschema:"Recommended URL-free provider or workspace.host_aliases key (e.g. github, gitlab, bitbucket, codeberg, or custom alias) used with owner and repo"`
	Host       string `json:"host,omitempty" jsonschema:"Optional explicit Git host when provider is not used"`
	Owner      string `json:"owner,omitempty" jsonschema:"Repository owner or organization name (used with provider or host)"`
	Repo       string `json:"repo,omitempty" jsonschema:"Repository name (used with provider or host)"`
	Protocol   string `json:"protocol,omitempty" jsonschema:"Clone protocol when using provider/host: https (default) or ssh"`
	URL        string `json:"url,omitempty" jsonschema:"Legacy full Git repository URL (prefer provider+owner+repo to avoid MCP host URL filtering)"`
	Branch     string `json:"branch,omitempty" jsonschema:"Optional branch or tag to check out"`
	Depth      int    `json:"depth,omitempty" jsonschema:"Optional shallow clone depth (positive integer)"`
	Background bool   `json:"background,omitempty" jsonschema:"Run git clone as a background task returning task_id for poll_bg/wait_bg (recommended for large repos)"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds"`
}

// DevContainerControlInput is the input schema for devcontainer_control.
type DevContainerControlInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Repository directory using dot-free workspace alias (ws_...) or canonical <host>/<owner>/<repo>/..."`
	Action     string `json:"action" jsonschema:"Lifecycle action to perform: status, up, rebuild, or stop"`
	Background bool   `json:"background,omitempty" jsonschema:"Run up or rebuild as a background task returning task_id for poll_bg/wait_bg (recommended when pulling or building Dev Container images)"`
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

// ReadImageInput is the input schema for read_image.
type ReadImageInput struct {
	Path          string `json:"path,omitempty" jsonschema:"Workspace image file path (PNG, JPEG, WebP, or GIF, max 5 MiB) using dot-free alias (e.g. ws_repo_a1b2c3/shots/frame.png) or canonical <host>/<owner>/<repo>/... (mutually exclusive with container_path)"`
	WorkDir       string `json:"work_dir,omitempty" jsonschema:"Repository directory (ws_... alias or canonical path) required when reading container_path from a DevContainer"`
	ContainerPath string `json:"container_path,omitempty" jsonschema:"Absolute image file path inside the repository's DevContainer (e.g. /tmp/shot.png); requires work_dir and DevContainer runtime"`
}

// ReadAudioInput is the input schema for read_audio.
type ReadAudioInput struct {
	Path          string `json:"path,omitempty" jsonschema:"Workspace audio file path (WAV, MP3, OGG, FLAC, M4A/MP4, AAC, or WebM, max 5 MiB) using dot-free alias (e.g. ws_repo_a1b2c3/out/sfx.mp3) or canonical <host>/<owner>/<repo>/... (mutually exclusive with container_path)"`
	WorkDir       string `json:"work_dir,omitempty" jsonschema:"Repository directory (ws_... alias or canonical path) required when reading container_path from a DevContainer"`
	ContainerPath string `json:"container_path,omitempty" jsonschema:"Absolute audio file path inside the repository's DevContainer (e.g. /tmp/demo.mp3); requires work_dir and DevContainer runtime"`
}

// ListInboxInput is the input schema for list_inbox.
type ListInboxInput struct {
	SubDir     string `json:"sub_dir,omitempty" jsonschema:"Optional subdirectory relative to the shared assets space (use outbox or outbox/<dir> to browse exported files when outbox is enabled)"`
	MaxDepth   int    `json:"max_depth,omitempty" jsonschema:"Maximum recursion depth (default 2, max 5)"`
	MaxEntries int    `json:"max_entries,omitempty" jsonschema:"Maximum entries to return (default 200, max 1000)"`
}

// ImportAssetInput is the input schema for import_asset.
type ImportAssetInput struct {
	Source    string `json:"source" jsonschema:"Relative file path from list_inbox (bare path for shared inbox, or outbox/<path> for files exported to the shared outbox)"`
	Dest      string `json:"dest" jsonschema:"Destination file path inside a repository using dot-free workspace alias (e.g. ws_repo_a1b2c3/assets/bg.png) or canonical <host>/<owner>/<repo>/..."`
	Overwrite bool   `json:"overwrite,omitempty" jsonschema:"Overwrite destination file if it already exists (default false)"`
}

// SyncInboxInput is the input schema for sync_inbox.
type SyncInboxInput struct {
	JobID any `json:"job_id,omitempty" jsonschema:"Optional async sync job ID returned by sync_inbox when _async is enabled; when provided, queries job status instead of triggering a new sync"`
}

// ExportAssetInput is the input schema for export_asset.
type ExportAssetInput struct {
	Source    string `json:"source" jsonschema:"Source file path inside an authorized repository using dot-free workspace alias (e.g. ws_repo_a1b2c3/dist/report.pdf) or canonical <host>/<owner>/<repo>/..."`
	Dest      string `json:"dest" jsonschema:"Relative destination file path inside the shared assets outbox (e.g. reports/report.pdf); becomes readable as outbox/<dest> via list_inbox/import_asset"`
	Overwrite bool   `json:"overwrite,omitempty" jsonschema:"Overwrite destination file in the shared outbox if it already exists (default false)"`
}

// SyncOutboxInput is the input schema for sync_outbox.
type SyncOutboxInput struct {
	JobID any `json:"job_id,omitempty" jsonschema:"Optional async sync job ID returned by sync_outbox when _async is enabled; when provided, queries job status instead of triggering a new upload"`
}

// CreatePreviewLinkInput is the input schema for create_preview_link.
type CreatePreviewLinkInput struct {
	Path          string `json:"path,omitempty" jsonschema:"Workspace file path using dot-free alias (e.g. ws_repo_a1b2c3/out/demo.wav) or canonical <host>/<owner>/<repo>/... (mutually exclusive with container_path)"`
	WorkDir       string `json:"work_dir,omitempty" jsonschema:"Repository directory (ws_... alias or canonical path) required when reading container_path from a DevContainer"`
	ContainerPath string `json:"container_path,omitempty" jsonschema:"Absolute file path inside the repository's DevContainer (e.g. /tmp/demo.mp3); requires work_dir and DevContainer runtime"`
	Filename      string `json:"filename,omitempty" jsonschema:"Optional override filename for the signed preview/download link (basename only)"`
	TTLMinutes    int    `json:"ttl_minutes,omitempty" jsonschema:"Optional link lifetime in minutes (defaults to server preview.default_ttl, capped at preview.max_ttl)"`
}

// SearchCodeInput is the input schema for search_code.
type SearchCodeInput struct {
	Dir        string `json:"dir" jsonschema:"Directory path using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>"`
	Pattern    string `json:"pattern" jsonschema:"Regular expression pattern to match"`
	MaxResults int    `json:"max_results,omitempty" jsonschema:"Maximum matches to return (default 50, max 200)"`
}

// GitStatusInput is the input schema for git_status.
type GitStatusInput struct {
	Dir string `json:"dir" jsonschema:"Git repository directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>"`
}

// RunCommandInput is the input schema for run_bash and run_python.
type RunCommandInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>/..."`
	Script     string `json:"script" jsonschema:"Script or command body to execute"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional sync timeout in seconds (default 30s, capped at server max_sync_timeout default 45s; use start_bg for >15-20s operations)"`
}

// RunControlCLIInput is the input schema for run_control_cli.
type RunControlCLIInput struct {
	Project    string   `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string   `json:"work_dir" jsonschema:"Working directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>/..."`
	CLI        string   `json:"cli" jsonschema:"Control-plane CLI binary to run outside DevContainer (must be one of: gh, tea, git)"`
	Args       []string `json:"args" jsonschema:"Argument array passed directly to the CLI without shell interpretation"`
	TimeoutSec int      `json:"timeout_sec,omitempty" jsonschema:"Optional execution timeout in seconds"`
}

// StartBGInput is the input schema for start_bg.
type StartBGInput struct {
	Project    string `json:"project,omitempty" jsonschema:"Optional workspace alias (ws_...) or canonical project ID; auto-derived from work_dir if omitted"`
	WorkDir    string `json:"work_dir" jsonschema:"Working directory using dot-free workspace alias (e.g. ws_repo_a1b2c3) or canonical <host>/<owner>/<repo>/..."`
	Command    string `json:"command" jsonschema:"Shell command to run in the background"`
	TimeoutSec int    `json:"timeout_sec,omitempty" jsonschema:"Optional maximum lifetime in seconds"`
}

// PollBGInput is the input schema for poll_bg.
type PollBGInput struct {
	ID        string `json:"id" jsonschema:"Background task ID returned by start_bg, clone_repo(background=true), or devcontainer_control(background=true)"`
	Offset    int64  `json:"offset,omitempty" jsonschema:"Byte offset to read incremental output from"`
	MaxBytes  int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes to return (default 32768)"`
	RawOutput bool   `json:"raw_output,omitempty" jsonschema:"If true, return raw bytes without stripping ANSI sequences or collapsing carriage-return progress bars (default false)"`
}

// WaitBGInput is the input schema for wait_bg.
type WaitBGInput struct {
	ID             string `json:"id" jsonschema:"Background task ID returned by start_bg, clone_repo(background=true), or devcontainer_control(background=true)"`
	Offset         int64  `json:"offset,omitempty" jsonschema:"Byte offset to read incremental output from"`
	MaxBytes       int    `json:"max_bytes,omitempty" jsonschema:"Maximum output bytes to return (default 32768)"`
	WaitTimeoutSec int    `json:"wait_timeout_sec,omitempty" jsonschema:"Seconds to wait for completion before returning current output (default 25, max 60)"`
	RawOutput      bool   `json:"raw_output,omitempty" jsonschema:"If true, return raw bytes without stripping ANSI sequences or collapsing carriage-return progress bars (default false)"`
}

// KillBGInput is the input schema for kill_bg.
type KillBGInput struct {
	ID string `json:"id" jsonschema:"Background task ID to terminate"`
}

// ListBGInput is the input schema for list_bg.
type ListBGInput struct{}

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
	var hostAliases map[string]string
	var assetsCfg config.AssetsConfig
	if deps.Config != nil {
		hostAliases = deps.Config.Workspace.HostAliases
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
			auditReceivingMiddleware(deps.Logger, deps.Workspace, deps.Tasks, hostAliases),
			rbacReceivingMiddleware(authz),
		)
	} else {
		srv.AddReceivingMiddleware(auditReceivingMiddleware(deps.Logger, deps.Workspace, deps.Tasks, hostAliases))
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
		Name:        "clone_repo",
		Description: "Clone a remote Git repository into the canonical <host>/<owner>/<repo> workspace directory on the control plane (enforcing allowed_projects) and return its dot-free alias. Prefer passing URL-free provider+owner+repo (e.g. provider=github) to avoid host URL interception, and set background=true for large repos.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in CloneRepoInput) (*sdkmcp.CallToolResult, any, error) {
		cloneOpts := task.CloneRepoOptions{
			URL:         in.URL,
			Provider:    in.Provider,
			Host:        in.Host,
			Owner:       in.Owner,
			Repo:        in.Repo,
			Protocol:    in.Protocol,
			Branch:      in.Branch,
			Depth:       in.Depth,
			Timeout:     time.Duration(in.TimeoutSec) * time.Second,
			Background:  in.Background,
			HostAliases: hostAliases,
		}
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
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "devcontainer_control",
		Description: "Inspect status, start/warm up (up), rebuild (--remove-existing-container), or stop the Dev Container for a repository (accepts dot-free workspace alias ws_... or canonical path). Set background=true for up or rebuild when pulling/building large images, then track progress with wait_bg/poll_bg.",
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
		res, err := deps.Workspace.ReadFile(in.Path, in.StartLine, in.MaxLines)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Path)
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "read_image",
		Description: "Read a raster image file (PNG, JPEG, WebP, or GIF, up to 5 MiB) from either a workspace path ('path') or a DevContainer-internal path ('work_dir' + 'container_path', e.g. /tmp/shot.png) and return native MCP ImageContent for visual inspection.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ReadImageInput) (*sdkmcp.CallToolResult, any, error) {
		wsPath := strings.TrimSpace(in.Path)
		containerPath := strings.TrimSpace(in.ContainerPath)
		if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
			return nil, nil, errors.New("provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
		}

		var (
			res *workspace.ReadImageResult
			err error
		)
		if wsPath != "" {
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, wsPath); err != nil {
				return nil, nil, err
			}
			res, err = deps.Workspace.ReadImage(wsPath)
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
			data, readErr := deps.Tasks.ReadContainerFile(ctx, in.WorkDir, containerPath, workspace.MaxReadImageBytes)
			if readErr != nil {
				return nil, nil, readErr
			}
			mimeType, valErr := workspace.ValidateImageBytes(containerPath, data)
			if valErr != nil {
				return nil, nil, valErr
			}
			res = &workspace.ReadImageResult{
				Path:      containerPath,
				Source:    "devcontainer",
				MIMEType:  mimeType,
				SizeBytes: int64(len(data)),
				Data:      data,
			}
		}

		metaJSON, err := json.Marshal(res)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal image metadata: %w", err)
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.TextContent{Text: string(metaJSON)},
				&sdkmcp.ImageContent{
					Data:     res.Data,
					MIMEType: res.MIMEType,
				},
			},
		}, nil, nil
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "read_audio",
		Description: "Read an audio file (WAV, MP3, OGG, FLAC, M4A/MP4, AAC, or WebM, up to 5 MiB) from either a workspace path ('path') or a DevContainer-internal path ('work_dir' + 'container_path', e.g. /tmp/demo.mp3) and return native MCP AudioContent for multimodal audio inspection.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ReadAudioInput) (*sdkmcp.CallToolResult, any, error) {
		wsPath := strings.TrimSpace(in.Path)
		containerPath := strings.TrimSpace(in.ContainerPath)
		if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
			return nil, nil, errors.New("provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
		}

		var (
			res *workspace.ReadAudioResult
			err error
		)
		if wsPath != "" {
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, wsPath); err != nil {
				return nil, nil, err
			}
			res, err = deps.Workspace.ReadAudio(wsPath)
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
			data, readErr := deps.Tasks.ReadContainerFile(ctx, in.WorkDir, containerPath, workspace.MaxReadAudioBytes)
			if readErr != nil {
				return nil, nil, readErr
			}
			mimeType, valErr := workspace.ValidateAudioBytes(containerPath, data)
			if valErr != nil {
				return nil, nil, valErr
			}
			res = &workspace.ReadAudioResult{
				Path:      containerPath,
				Source:    "devcontainer",
				MIMEType:  mimeType,
				SizeBytes: int64(len(data)),
				Data:      data,
			}
		}

		metaJSON, err := json.Marshal(res)
		if err != nil {
			return nil, nil, fmt.Errorf("marshal audio metadata: %w", err)
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.TextContent{Text: string(metaJSON)},
				&sdkmcp.AudioContent{
					Data:     res.Data,
					MIMEType: res.MIMEType,
				},
			},
		}, nil, nil
	})

	inboxDir := strings.TrimSpace(assetsCfg.InboxDir)
	outboxDir := strings.TrimSpace(assetsCfg.OutboxDir)

	if inboxDir != "" || outboxDir != "" {
		maxImportBytes := assetsCfg.MaxImportBytes

		listDesc := "List files and subdirectories in the shared read-only assets inbox directory (skips dotfiles and in-flight .partial sync files)."
		importDesc := "Copy a file from the shared read-only assets inbox into a repository path (accepts dot-free workspace alias ws_.../assets/file or canonical path)."
		if outboxDir != "" {
			listDesc = "List files and subdirectories in the shared assets space (read-only inbox plus exported files under the virtual outbox/ prefix; skips dotfiles and in-flight .partial sync files)."
			importDesc = "Copy a file from the shared assets inbox or shared outbox (using outbox/<rel> paths from list_inbox) into a repository path (accepts dot-free workspace alias ws_.../assets/file or canonical path)."
		}

		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "list_inbox",
			Description: listDesc,
			Annotations: readOnlyAnn,
		}, func(_ context.Context, _ *sdkmcp.CallToolRequest, in ListInboxInput) (*sdkmcp.CallToolResult, any, error) {
			res, err := deps.Workspace.ListSharedAssets(inboxDir, outboxDir, in.SubDir, in.MaxDepth, in.MaxEntries)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)
		})

		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "import_asset",
			Description: importDesc,
		}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ImportAssetInput) (*sdkmcp.CallToolResult, any, error) {
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Dest); err != nil {
				return nil, nil, err
			}
			res, err := deps.Workspace.ImportAssetFromShared(inboxDir, outboxDir, in.Source, in.Dest, maxImportBytes, in.Overwrite)
			if err != nil {
				return nil, nil, err
			}
			deps.Tasks.TouchActivity(in.Dest)
			return jsonToolResult(res)
		})
	}

	if inboxDir != "" && strings.TrimSpace(assetsCfg.SyncURL) != "" {
		syncOpts := workspace.SyncInboxOptions{
			URL:              assetsCfg.SyncURL,
			StatusURL:        assetsCfg.SyncStatusURL,
			Payload:          assetsCfg.SyncPayload,
			BasicAuthUser:    assetsCfg.SyncBasicAuthUser,
			BasicAuthPassEnv: assetsCfg.SyncBasicAuthPassEnv,
			BearerTokenEnv:   assetsCfg.SyncBearerTokenEnv,
			Timeout:          assetsCfg.SyncTimeout.Duration,
		}
		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "sync_inbox",
			Description: "Trigger immediate on-demand synchronization of the external assets sidecar (e.g. rclone rcd) into the shared assets inbox, or pass job_id to poll async job status.",
		}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SyncInboxInput) (*sdkmcp.CallToolResult, any, error) {
			opts := syncOpts
			opts.JobID = in.JobID
			res, err := workspace.SyncInbox(ctx, opts)
			if err != nil {
				return nil, nil, err
			}
			return jsonToolResult(res)
		})
	}

	if outboxDir != "" {
		maxExportBytes := assetsCfg.MaxExportBytes

		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "export_asset",
			Description: "Copy a regular file from an authorized repository into the shared assets outbox (returns dest as outbox/<rel>, immediately readable by other repositories via list_inbox/import_asset; gated by per-client allow_shared_space_write RBAC).",
		}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ExportAssetInput) (*sdkmcp.CallToolResult, any, error) {
			if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Source); err != nil {
				return nil, nil, err
			}
			res, err := deps.Workspace.ExportAsset(outboxDir, in.Source, in.Dest, maxExportBytes, in.Overwrite)
			if err != nil {
				return nil, nil, err
			}
			deps.Tasks.TouchActivity(in.Source)
			return jsonToolResult(res)
		})

		if strings.TrimSpace(assetsCfg.OutboxSyncURL) != "" {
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
			outboxSyncOpts := workspace.SyncInboxOptions{
				URL:              assetsCfg.OutboxSyncURL,
				StatusURL:        outboxStatusURL,
				Payload:          assetsCfg.OutboxSyncPayload,
				BasicAuthUser:    outboxBasicUser,
				BasicAuthPassEnv: outboxBasicPassEnv,
				BearerTokenEnv:   outboxBearerEnv,
				Timeout:          assetsCfg.OutboxSyncTimeout.Duration,
			}
			sdkmcp.AddTool(srv, &sdkmcp.Tool{
				Name:        "sync_outbox",
				Description: "Trigger immediate on-demand upload of the shared assets outbox to remote storage via the external assets sidecar (e.g. rclone rcd), or pass job_id to poll async job status (gated by per-client allow_shared_space_write RBAC).",
			}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SyncOutboxInput) (*sdkmcp.CallToolResult, any, error) {
				opts := outboxSyncOpts
				opts.JobID = in.JobID
				res, err := workspace.SyncInbox(ctx, opts)
				if err != nil {
					return nil, nil, err
				}
				return jsonToolResult(res)
			})
		}
	}

	if deps.Preview != nil {
		previewSvc := deps.Preview
		sdkmcp.AddTool(srv, &sdkmcp.Tool{
			Name:        "create_preview_link",
			Description: "Generate a short-lived HMAC-signed HTTPS preview/download URL for an evaluation artifact (audio, MIDI, image, video, PDF, or text) from either a workspace file ('path') or a DevContainer-internal path ('work_dir' + 'container_path', e.g. /tmp/demo.mp3) without polluting Git or the shared assets space.",
		}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in CreatePreviewLinkInput) (*sdkmcp.CallToolResult, any, error) {
			wsPath := strings.TrimSpace(in.Path)
			containerPath := strings.TrimSpace(in.ContainerPath)
			if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
				return nil, nil, errors.New("provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
			}

			var (
				filename string
				data     []byte
				source   string
				err      error
			)
			if wsPath != "" {
				if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, wsPath); err != nil {
					return nil, nil, err
				}
				filename, data, err = deps.Workspace.ReadFileBytes(wsPath, previewSvc.MaxFileBytes())
				if err != nil {
					return nil, nil, err
				}
				deps.Tasks.TouchActivity(wsPath)
				source = "workspace"
			} else {
				if strings.TrimSpace(in.WorkDir) == "" {
					return nil, nil, errors.New("work_dir is required when container_path is provided")
				}
				if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.WorkDir); err != nil {
					return nil, nil, err
				}
				if err := authorizeContainerPathAccess(ctx, authz); err != nil {
					return nil, nil, err
				}
				data, err = deps.Tasks.ReadContainerFile(ctx, in.WorkDir, containerPath, previewSvc.MaxFileBytes())
				if err != nil {
					return nil, nil, err
				}
				filename = path.Base(containerPath)
				source = "devcontainer"
			}

			if override := strings.TrimSpace(in.Filename); override != "" {
				filename = override
			}
			var ttl time.Duration
			if in.TTLMinutes > 0 {
				ttl = time.Duration(in.TTLMinutes) * time.Minute
			}
			clientID := security.OAuthClientIDFromContext(ctx)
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
		matches, err := deps.Workspace.SearchCode(in.Dir, in.Pattern, in.MaxResults)
		if err != nil {
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Dir)
		return jsonToolResult(map[string]any{"matches": matches})
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "git_status",
		Description: "Inspect read-only Git branch and working-tree status for a repository (accepts dot-free workspace alias ws_... or canonical path).",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in GitStatusInput) (*sdkmcp.CallToolResult, any, error) {
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, in.Dir); err != nil {
			return nil, nil, err
		}
		res, err := deps.Workspace.GitStatus(ctx, in.Dir)
		if err != nil {
			if errors.Is(err, exec.ErrNotFound) {
				deps.Tasks.NotifyMissingTool("git_status", in.Dir, "git", err)
			}
			return nil, nil, err
		}
		deps.Tasks.TouchActivity(in.Dir)
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "run_bash",
		Description: "Run a short bash script synchronously inside a repository (accepts dot-free workspace alias ws_...; routed into DevContainer when configured). Default timeout is 30s (hard cap default 45s to stay within MCP host RPC limits); for commands expected to take >15-20s (clones, installs, builds, long tests), use start_bg instead. Direct invocation of gh or tea is forbidden here; use run_control_cli.",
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
		Name:        "run_control_cli",
		Description: "Run a whitelisted control-plane CLI (gh, tea, or git) directly outside DevContainer using an argument array (no shell; accepts dot-free workspace alias ws_...), reusing control-plane credentials and safe.directory.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in RunControlCLIInput) (*sdkmcp.CallToolResult, any, error) {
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
		res, err := deps.Tasks.RunControlCLI(ctx, proj, in.WorkDir, in.CLI, in.Args, time.Duration(in.TimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "start_bg",
		Description: "Start a long-running shell command in the background inside a repository (accepts dot-free workspace alias ws_...) with its own process group and persistent log file. Use for operations expected to take >15-20s. Direct invocation of gh or tea is forbidden here; use run_control_cli.",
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
		Name:        "poll_bg",
		Description: "Poll status and incremental output from a background task by task ID and byte offset. Pass next_offset on subsequent calls to continue incrementally; if truncated=true, earlier bytes fell outside the in-memory sliding window (full log is persisted on the server at task.log_path; narrow command output or re-run with redirection if needed). Strips ANSI codes and collapses carriage-return progress frames by default (set raw_output=true for raw bytes).",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in PollBGInput) (*sdkmcp.CallToolResult, any, error) {
		if taskProj, ok := deps.Tasks.TaskProject(in.ID); ok {
			if err := authorizeProjectID(ctx, authz, taskProj); err != nil {
				return nil, nil, err
			}
		}
		res, err := deps.Tasks.PollBG(in.ID, in.Offset, in.MaxBytes)
		if err != nil {
			return nil, nil, err
		}
		if !in.RawOutput {
			res.Output = security.CleanTerminalOutput(res.Output)
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "wait_bg",
		Description: "Wait up to wait_timeout_sec (max 60s) for a background task to finish and return its status and incremental output. Pass next_offset on subsequent calls to continue incrementally; if truncated=true, earlier bytes fell outside the in-memory sliding window (full log is persisted on the server at task.log_path; narrow command output or re-run with redirection if needed). Strips ANSI codes and collapses carriage-return progress frames by default (set raw_output=true for raw bytes).",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in WaitBGInput) (*sdkmcp.CallToolResult, any, error) {
		if taskProj, ok := deps.Tasks.TaskProject(in.ID); ok {
			if err := authorizeProjectID(ctx, authz, taskProj); err != nil {
				return nil, nil, err
			}
		}
		res, err := deps.Tasks.WaitBG(ctx, in.ID, in.Offset, in.MaxBytes, time.Duration(in.WaitTimeoutSec)*time.Second)
		if err != nil {
			return nil, nil, err
		}
		if !in.RawOutput {
			res.Output = security.CleanTerminalOutput(res.Output)
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "kill_bg",
		Description: "Terminate a running background task and its entire process group.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in KillBGInput) (*sdkmcp.CallToolResult, any, error) {
		if taskProj, ok := deps.Tasks.TaskProject(in.ID); ok {
			if err := authorizeProjectID(ctx, authz, taskProj); err != nil {
				return nil, nil, err
			}
		}
		res, err := deps.Tasks.KillBG(in.ID)
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})

	sdkmcp.AddTool(srv, &sdkmcp.Tool{
		Name:        "list_bg",
		Description: "List all tracked background tasks and their current lifecycle states.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ ListBGInput) (*sdkmcp.CallToolResult, any, error) {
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
		Stateless:                  true,
		DisableLocalhostProtection: len(allowedHosts) > 0,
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
		prHandler := oauthProtectedResourceHandler(deps.Config.Auth.OAuth, mcpPath)
		mux.Handle("/.well-known/oauth-protected-resource", prHandler)
		if mcpPath != "/" {
			mux.Handle("/.well-known/oauth-protected-resource"+mcpPath, prHandler)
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

	var handler http.Handler = mux
	if len(allowedHosts) > 0 {
		handler = hostAllowlistMiddleware(allowedHosts, mux)
	}
	return handler, nil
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

func hostAllowlistMiddleware(allowedHosts []string, next http.Handler) http.Handler {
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

	if hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1" {
		return true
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

func resolveAuthorizer(deps Dependencies) (*security.ClientAuthorizer, error) {
	if deps.Authorizer != nil {
		return deps.Authorizer, nil
	}
	if deps.Config == nil {
		return nil, nil
	}
	// Local development bypass intentionally disables authentication (and therefore
	// client identity), so per-client RBAC cannot be enforced.
	if deps.Config.Auth.LocalDevBypass {
		return nil, nil
	}
	if len(deps.Config.Auth.OAuth.Builtin.Clients) == 0 {
		return nil, nil
	}

	// Defense in depth: Config.Validate rejects this combination, but NewServer may be
	// constructed directly (e.g. in tests or embedded callers). Refuse to build an
	// authorizer that would silently fail open for Cloudflare Access / external OAuth
	// tokens, which carry no built-in OAuth client_id.
	authMode := strings.ToLower(strings.TrimSpace(deps.Config.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	provider := strings.ToLower(strings.TrimSpace(deps.Config.Auth.OAuth.Provider))
	if provider == "" {
		provider = "builtin"
	}
	if authMode != "oauth" || provider != "builtin" {
		return nil, fmt.Errorf("per-client RBAC under auth.oauth.builtin.clients requires auth.mode=oauth and auth.oauth.provider=builtin (got mode=%q provider=%q)", authMode, provider)
	}

	policies := make(map[string]security.ClientPolicy, len(deps.Config.Auth.OAuth.Builtin.Clients))
	for rawID, c := range deps.Config.Auth.OAuth.Builtin.Clients {
		policies[strings.TrimSpace(rawID)] = security.ClientPolicy{
			Role:                  c.Role,
			AllowedTools:          c.AllowedTools,
			DeniedTools:           c.DeniedTools,
			AllowedProjects:       c.AllowedProjects,
			AllowSharedSpaceWrite: c.AllowSharedSpaceWrite,
			AllowSubagentReview:   c.AllowSubagentReview,
			AllowSubagentDispatch: c.AllowSubagentDispatch,
		}
	}
	return security.NewClientAuthorizer(policies)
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
