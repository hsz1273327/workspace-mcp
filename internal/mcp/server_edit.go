package mcp

import (
	"context"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func registerApplyPatchTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "apply_patch",
		Description: "Atomically apply a standard Git unified diff patch (diff --git a/<path> b/<path> format, parsed natively by go-gitdiff, supporting single- or multi-file create, modify, delete) in-process inside a repository (accepts dot-free workspace alias ws_... or canonical path). Validates all hunks and context lines in memory before writing (auto-recalculates @@ hunk line counts for diff --git patches and supports unique-context offset relocation); refuses symlinks, path traversal, and .git/ metadata edits. Set dry_run=true to preview changes without writing.",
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

func registerEditFileTool(srv *sdkmcp.Server, deps Dependencies, authz *security.ClientAuthorizer) {
	addAuditedTool(srv, &sdkmcp.Tool{
		Name:        "edit_file",
		Description: "Atomically apply structured single- or multi-file edits (modify with ordered exact search-and-replace blocks, create, or delete) in-process inside a repository (accepts dot-free workspace alias ws_... or canonical path). Requires a unique target match by default (replace_all=false); validates all files in memory before committing atomically; refuses symlinks, path traversal, and .git/ metadata edits. Set dry_run=true to preview changes without writing.",
	}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, in EditFileInput) (*sdkmcp.CallToolResult, any, error) {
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
		res, err := deps.Workspace.EditFile(in.WorkDir, in.Files, in.DryRun)
		if err != nil {
			return nil, nil, err
		}
		if !in.DryRun {
			deps.Tasks.TouchActivity(in.WorkDir)
		}
		return jsonToolResult(res)
	})
}
