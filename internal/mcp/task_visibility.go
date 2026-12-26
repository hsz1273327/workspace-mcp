package mcp

import (
	"context"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

// taskVisibleToClientInfo enforces both project RBAC scope and per-task owner isolation
// for non-shared tasks (OwnerClientID set && !SharedOutput).
//
// Why: Centralized visibility check ensures list, output tail, and kill endpoints apply
// identical Fail-Closed rules so restricted clients cannot probe or cancel another
// client's private sideload task.
func taskVisibleToClientInfo(ctx context.Context, authz *security.ClientAuthorizer, info task.BGTaskInfo) bool {
	if !taskVisibleToClient(ctx, authz, info.Project) {
		return false
	}
	owner := strings.TrimSpace(info.OwnerClientID)
	if owner == "" || info.SharedOutput {
		return true
	}
	if !authz.HasProjectRestriction(ctx) {
		return true
	}
	caller := strings.TrimSpace(security.OAuthClientIDFromContext(ctx))
	return caller != "" && caller == owner
}

func taskVisibleToClient(ctx context.Context, authz *security.ClientAuthorizer, projectID string) bool {
	if !authz.HasProjectRestriction(ctx) {
		return true
	}
	if strings.TrimSpace(projectID) == "" {
		return false
	}
	return authz.AuthorizeProject(ctx, projectID)
}
