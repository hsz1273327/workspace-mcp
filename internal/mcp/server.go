package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"path"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/preview"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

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
	//Why: Derive runtime config snapshot exclusively from the sealed RuntimePlan so tool
	// registration, auth behavior, and middleware cannot diverge from the compiled Authorizer.
	deps.Config = deps.Plan.Config()
	if deps.Config == nil {
		return nil, errors.New("sealed RuntimePlan config is unavailable")
	}

	readOnlyAnn := &sdkmcp.ToolAnnotations{ReadOnlyHint: true}
	assetsCfg := deps.Config.Sideload.Assets

	srv := sdkmcp.NewServer(&sdkmcp.Implementation{
		Name:    "workspace-mcp",
		Title:   "Workspace MCP",
		Version: ver,
		Icons:   serverIcons(deps.Config),
	}, nil)
	srv.AddReceivingMiddleware(
		auditReceivingMiddleware(deps.Logger, deps.Workspace, deps.Tasks, deps.Config),
		rbacReceivingMiddleware(authz),
	)

	registerWorkspaceTools(srv, deps, authz, readOnlyAnn, assetsCfg)
	registerExecutionTools(srv, deps, authz, assetsCfg)
	registerReviewCodeTool(srv, deps, authz)
	registerDispatchSubagentTool(srv, deps, authz)

	return srv, nil
}

func registerWorkspaceTools(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, readOnlyAnn *sdkmcp.ToolAnnotations, assetsCfg config.AssetsConfig) {
	registerListWorkspacesTool(srv, deps, authz, readOnlyAnn)
	registerDevContainerControlTool(srv, deps, authz)
	registerListDirTool(srv, deps, authz, readOnlyAnn)
	registerReadFileTool(srv, deps, authz, readOnlyAnn)
	registerApplyPatchTool(srv, deps, authz)
	registerReadMediaTool(srv, deps, authz, readOnlyAnn)
	registerSharedAssetsTool(srv, deps, authz, assetsCfg)
	registerCreatePreviewLinkTool(srv, deps, authz)
	registerSearchCodeTool(srv, deps, authz, readOnlyAnn)
}

func registerListWorkspacesTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, readOnlyAnn *sdkmcp.ToolAnnotations) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "list_workspaces",
		Description: "List allowed repositories along with their dot-free workspace alias (ws_...), canonical <host>/<owner>/<repo> name, and Git/DevContainer indicators. Prefer passing the dot-free alias to other tools to avoid MCP host URL filtering.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ ListWorkspacesInput) (*sdkmcp.CallToolResult, any, error) {
		list, err := deps.Workspace.ListWorkspaces()
		if err != nil {
			return nil, nil, err
		}
		if authz.HasProjectRestriction(ctx) {
			filtered := make([]workspace.Info, 0, len(list))
			for _, item := range list {
				if authz.AuthorizeProject(ctx, item.Name) {
					filtered = append(filtered, item)
				}
			}
			list = filtered
		}
		return jsonToolResult(map[string]any{"workspaces": list})
	})
}

func registerDevContainerControlTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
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
		timeout, err := parseOptionalTimeoutSec("timeout_sec", in.TimeoutSec)
		if err != nil {
			return nil, nil, err
		}
		res, err := deps.Tasks.ControlDevContainerWithOptions(ctx, task.DevContainerControlOptions{
			Project:    proj,
			WorkDir:    in.WorkDir,
			Action:     in.Action,
			Background: in.Background,
			Timeout:    timeout,
		})
		if err != nil {
			return nil, nil, err
		}
		return jsonToolResult(res)
	})
}

func registerListDirTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, readOnlyAnn *sdkmcp.ToolAnnotations) {
	addAuditedTool(srv, &sdkmcp.Tool{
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
}

func registerReadFileTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, readOnlyAnn *sdkmcp.ToolAnnotations) {
	addAuditedTool(srv, &sdkmcp.Tool{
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
}

func registerApplyPatchTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "apply_patch",
		Description: "Atomically apply a standard Unified Diff patch (parsed natively by go-gitdiff; Git diff --git format recommended, supporting single- or multi-file create, modify, delete) in-process inside a repository (accepts dot-free workspace alias ws_... or canonical path). Validates all hunks and exact context lines in memory before writing; refuses symlinks, path traversal, and .git/ metadata edits. Set dry_run=true to preview changes without writing.",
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
}

func registerReadMediaTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, readOnlyAnn *sdkmcp.ToolAnnotations) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "read_media",
		Description: "Read a raster image (PNG, JPEG, WebP, GIF) or audio file (WAV, MP3, OGG, FLAC, M4A/MP4, AAC, WebM), up to 5 MiB, from either a workspace path ('path') or a DevContainer-internal path ('work_dir' + 'container_path', e.g. /tmp/shot.png). Automatically detects image vs audio from magic bytes and returns native MCP ImageContent or AudioContent.",
		Annotations: readOnlyAnn,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in ReadMediaInput) (*sdkmcp.CallToolResult, any, error) {
		wsPath := strings.TrimSpace(in.Path)
		containerPath := strings.TrimSpace(in.ContainerPath)
		if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
			return nil, nil, errcode.New(errcode.InvalidParams, "provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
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
				return nil, nil, errcode.New(errcode.InvalidParams, "work_dir is required when container_path is provided")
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
			mediaContent = &sdkmcp.AudioContent{Data: res.Data, MIMEType: res.MIMEType}
		} else {
			mediaContent = &sdkmcp.ImageContent{Data: res.Data, MIMEType: res.MIMEType}
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{
				&sdkmcp.TextContent{Text: string(metaJSON)},
				mediaContent,
			},
		}, nil, nil
	})
}

func buildSharedAssetsSyncOptions(assetsCfg config.AssetsConfig, inboxDir, outboxDir string) (bool, workspace.SyncInboxOptions, bool, workspace.SyncInboxOptions) {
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
	return hasInboxSync, inboxSyncOpts, hasOutboxSync, outboxSyncOpts
}

func registerSharedAssetsTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, assetsCfg config.AssetsConfig) {
	inboxDir := strings.TrimSpace(assetsCfg.InboxDir)
	outboxDir := strings.TrimSpace(assetsCfg.OutboxDir)
	if inboxDir == "" && outboxDir == "" {
		return
	}
	maxImportBytes := assetsCfg.MaxImportBytes
	maxExportBytes := assetsCfg.MaxExportBytes
	hasInboxSync, inboxSyncOpts, hasOutboxSync, outboxSyncOpts := buildSharedAssetsSyncOptions(assetsCfg, inboxDir, outboxDir)

	enabledActions := []string{"list", "import"}
	if outboxDir != "" {
		enabledActions = append(enabledActions, "export")
	}
	if hasInboxSync || hasOutboxSync {
		enabledActions = append(enabledActions, "sync")
	}
	assetsDesc := fmt.Sprintf("Manage the shared assets space (enabled actions: %s). Use action=list to browse the read-only inbox (and virtual outbox/ prefix when enabled), action=import to copy a file into a repository, action=export to copy a repo file into the shared outbox (requires allow_shared_space_write), and action=sync (target=inbox|outbox) to trigger or poll external sidecar synchronization.", strings.Join(enabledActions, ", "))

	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "shared_assets",
		Description: assetsDesc,
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in SharedAssetsInput) (*sdkmcp.CallToolResult, any, error) {
		switch strings.ToLower(strings.TrimSpace(in.Action)) {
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
			return handleSharedAssetsSync(ctx, authz, in, hasInboxSync, inboxSyncOpts, hasOutboxSync, outboxSyncOpts)
		default:
			return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("invalid shared_assets action %q (must be list, import, export, or sync)", in.Action))
		}
	})
}

func handleSharedAssetsSync(ctx context.Context, authz *security.ClientAuthorizer, in SharedAssetsInput, hasInboxSync bool, inboxSyncOpts workspace.SyncInboxOptions, hasOutboxSync bool, outboxSyncOpts workspace.SyncInboxOptions) (*sdkmcp.CallToolResult, any, error) {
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
		return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("invalid shared_assets sync target %q (must be inbox or outbox)", in.Target))
	}
}

func readPreviewArtifact(ctx context.Context, deps Dependencies, authz *security.ClientAuthorizer, maxFileBytes int64, rawPath, rawWorkDir, rawContainerPath, rawFilename string) (string, []byte, string, error) {
	wsPath := strings.TrimSpace(rawPath)
	containerPath := strings.TrimSpace(rawContainerPath)
	if (wsPath == "" && containerPath == "") || (wsPath != "" && containerPath != "") {
		return "", nil, "", errcode.New(errcode.InvalidParams, "provide exactly one of 'path' (workspace file) or 'container_path' (DevContainer file with 'work_dir')")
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
		filename, data, err = deps.Workspace.ReadFileBytes(wsPath, maxFileBytes)
		if err != nil {
			return "", nil, "", err
		}
		deps.Tasks.TouchActivity(wsPath)
		source = "workspace"
	} else {
		if strings.TrimSpace(rawWorkDir) == "" {
			return "", nil, "", errcode.New(errcode.InvalidParams, "work_dir is required when container_path is provided")
		}
		if err := authorizeWorkspacePath(ctx, authz, deps.Workspace, rawWorkDir); err != nil {
			return "", nil, "", err
		}
		if err := authorizeContainerPathAccess(ctx, authz); err != nil {
			return "", nil, "", err
		}
		data, err = deps.Tasks.ReadContainerFile(ctx, rawWorkDir, containerPath, maxFileBytes)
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

func registerCreatePreviewLinkTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	if deps.Preview == nil {
		return
	}
	previewSvc := deps.Preview
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "create_preview_link",
		Description: "Generate a short-lived HMAC-signed HTTPS preview/download URL for a single evaluation artifact ('path' or 'work_dir'+'container_path') or a zero-CDN side-by-side comparison gallery ('items', up to 20 images/audio/video/PDF/text artifacts) without polluting Git or the shared assets space.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in CreatePreviewLinkInput) (*sdkmcp.CallToolResult, any, error) {
		var ttl time.Duration
		if in.TTLMinutes > 0 {
			//Why: Guard against int64 multiplication overflow so huge ttl_minutes clamp to
			// preview.max_ttl instead of wrapping negative and silently falling back to default TTL.
			const maxTTLMinutes = math.MaxInt64 / int64(time.Minute)
			if int64(in.TTLMinutes) >= maxTTLMinutes {
				ttl = time.Duration(math.MaxInt64)
			} else {
				ttl = time.Duration(in.TTLMinutes) * time.Minute
			}
		}
		clientID := security.OAuthClientIDFromContext(ctx)

		if len(in.Items) > 0 {
			if strings.TrimSpace(in.Path) != "" || strings.TrimSpace(in.ContainerPath) != "" {
				return nil, nil, errcode.New(errcode.InvalidParams, "items is mutually exclusive with top-level path and container_path")
			}
			if len(in.Items) > preview.MaxGalleryItems {
				return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("items has %d entries, exceeding maximum of %d", len(in.Items), preview.MaxGalleryItems))
			}
			galleryInputs := make([]preview.GalleryItemInput, 0, len(in.Items))
			maxTotalBytes := previewSvc.MaxGalleryTotalBytes()
			var totalBytes int64
			for _, item := range in.Items {
				fname, data, src, err := readPreviewArtifact(ctx, deps, authz, previewSvc.MaxFileBytes(), item.Path, item.WorkDir, item.ContainerPath, item.Filename)
				if err != nil {
					return nil, nil, err
				}
				totalBytes += int64(len(data))
				if totalBytes > maxTotalBytes {
					return nil, nil, errcode.New(errcode.InvalidParams, fmt.Sprintf("gallery total size %d exceeds maximum allowed %d bytes", totalBytes, maxTotalBytes))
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

		filename, data, source, err := readPreviewArtifact(ctx, deps, authz, previewSvc.MaxFileBytes(), in.Path, in.WorkDir, in.ContainerPath, in.Filename)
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

func registerSearchCodeTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer, readOnlyAnn *sdkmcp.ToolAnnotations) {
	addAuditedTool(srv, &sdkmcp.Tool{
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
