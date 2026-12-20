package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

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
