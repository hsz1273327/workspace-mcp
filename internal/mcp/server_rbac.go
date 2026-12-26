package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func resolveAuthorizer(deps Dependencies) (*security.ClientAuthorizer, error) {
	if deps.Plan != nil && deps.Authorizer != nil {
		if deps.Authorizer.PlanFingerprint() != deps.Plan.Fingerprint() {
			return nil, errors.New("authorizer plan fingerprint does not match RuntimePlan")
		}
		return deps.Authorizer, nil
	}
	if deps.Authorizer != nil {
		return deps.Authorizer, nil
	}
	if deps.Plan != nil {
		return security.NewAuthorizerFromPlan(deps.Plan)
	}
	if deps.Config != nil {
		cfgCopy := *deps.Config
		if strings.TrimSpace(cfgCopy.Workspace.Root) == "" {
			cfgCopy.Workspace.Root = "/tmp/workspace-mcp-test"
		}
		if cfgCopy.Workspace.AllowedProjects.IsDenyAll() && !deps.Config.Workspace.AllowedProjects.IsDenyAll() {
			cfgCopy.Workspace.AllowedProjects = config.UnrestrictedAllowlist()
		}
		plan, err := config.Resolve(&cfgCopy)
		if err != nil {
			return nil, err
		}
		return security.NewAuthorizerFromPlan(plan)
	}
	// Minimal unit-test fallback when only Workspace and Tasks are provided without Config/Plan.
	cfg := config.Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = "/tmp/workspace-mcp-test"
	if strings.TrimSpace(cfg.Workspace.Root) == "" {
		cfg.Workspace.Root = "/tmp/workspace-mcp-test"
	}
	plan, err := config.Resolve(cfg)
	if err != nil {
		return nil, err
	}
	return security.NewAuthorizerFromPlan(plan)
}

func rbacReceivingMiddleware(authz *security.ClientAuthorizer) sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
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
					if t != nil && authz.AuthorizeTool(ctx, t.Name) {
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
				if !authz.AuthorizeTool(ctx, params.Name) {
					markAuditDenied(ctx)
					clientID := security.OAuthClientIDFromContext(ctx)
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
	clientID := security.OAuthClientIDFromContext(ctx)
	if strings.TrimSpace(projectID) == "" {
		if authz.HasProjectRestriction(ctx) {
			markAuditDenied(ctx)
			return fmt.Errorf("%w: client %q must target an allowed <host>/<owner>/<repo> project", errAccessDenied, clientID)
		}
		return nil
	}
	if !authz.AuthorizeProject(ctx, projectID) {
		markAuditDenied(ctx)
		return fmt.Errorf("%w: client %q is not permitted to access project %q", errAccessDenied, clientID, projectID)
	}
	return nil
}

// authorizeContainerPathAccess requires a write-capable (run_bash) client before
// reading arbitrary paths inside a DevContainer outside the workspace repository.
func authorizeContainerPathAccess(ctx context.Context, authz *security.ClientAuthorizer) error {
	if authz.AuthorizeTool(ctx, "run_bash") {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q requires run_bash capability to read container_path outside the workspace", errAccessDenied, clientID)
}

// authorizeWriteAction requires built-in write capability for mutating actions on consolidated
// tools that are otherwise visible to read-only clients (e.g. bg_task kill, shared_assets import/sync).
func authorizeWriteAction(ctx context.Context, authz *security.ClientAuthorizer, action string) error {
	if authz.AuthorizeBuiltinWrite(ctx) {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q is not permitted to perform write action %s", errAccessDenied, clientID, action)
}

// authorizeSharedSpaceWrite requires explicit allow_shared_space_write=true for
// shared-space write/upload actions (shared_assets export and sync target=outbox).
func authorizeSharedSpaceWrite(ctx context.Context, authz *security.ClientAuthorizer, action string) error {
	if authz.AuthorizeSharedSpaceWrite(ctx) {
		return nil
	}
	clientID := security.OAuthClientIDFromContext(ctx)
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q requires allow_shared_space_write=true for %s", errAccessDenied, clientID, action)
}

func authorizeWorkspacePath(ctx context.Context, authz *security.ClientAuthorizer, ws *workspace.Service, target string) error {
	if !authz.HasProjectRestriction(ctx) {
		return nil
	}
	projID, err := ws.ResolvePathProject(target)
	if err != nil {
		return err
	}
	return authorizeProjectID(ctx, authz, projID)
}
