package mcp

import (
	"context"
	"fmt"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/task"
)

// taskVisibleToClientInfo enforces both project RBAC scope and per-task owner isolation
// for non-shared tasks (OwnerClientID set && !SharedOutput).
//
// Why: Owner isolation must be keyed on TrustMultiClient (not HasProjectRestriction),
// because an unrestricted multi-client deployment still isolates private per-client tasks.
// Conversely, a project-restricted client can still inspect its own empty-project task
// (e.g., shared-outbox sideload job) when OwnerClientID matches the authenticated caller.
func taskVisibleToClientInfo(ctx context.Context, authz *security.ClientAuthorizer, info task.BGTaskInfo) bool {
	owner := strings.TrimSpace(info.OwnerClientID)
	caller := strings.TrimSpace(security.OAuthClientIDFromContext(ctx))
	multiClient := authz.TrustMode() == security.TrustMultiClient

	if multiClient && owner != "" && !info.SharedOutput {
		if caller == "" || caller != owner {
			return false
		}
	}

	projectID := strings.TrimSpace(info.Project)
	if projectID != "" {
		return taskVisibleToClient(ctx, authz, projectID)
	}
	if !authz.HasProjectRestriction(ctx) {
		return true
	}
	// Empty-project task viewed by a project-restricted client: allow only if explicitly
	// owned by this authenticated caller.
	return owner != "" && caller != "" && caller == owner
}

func authorizeBGTaskInfo(ctx context.Context, authz *security.ClientAuthorizer, info task.BGTaskInfo) error {
	//Why: Preserve audit project attribution for both bg_task and spilled sync logs
	// on allow and deny paths (replacing the setAuditProject side effect of authorizeProjectID).
	if proj := strings.TrimSpace(info.Project); isCanonicalProjectID(proj) {
		setAuditProject(ctx, proj)
	}
	if taskVisibleToClientInfo(ctx, authz, info) {
		return nil
	}
	clientID := strings.TrimSpace(security.OAuthClientIDFromContext(ctx))
	markAuditDenied(ctx)
	return fmt.Errorf("%w: client %q is not permitted to access background task %q", errAccessDenied, clientID, info.ID)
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
