package security

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

// TaskScopeKind classifies the visibility and authorization boundary of a background task.
// Zero value is TaskScopeUnknown (Fail-Closed).
type TaskScopeKind uint8

const (
	TaskScopeUnknown                TaskScopeKind = 0
	TaskScopeProject                TaskScopeKind = 1
	TaskScopeProjectAndSharedOutbox TaskScopeKind = 2
	TaskScopeSharedOutbox           TaskScopeKind = 3
	TaskScopeGlobalSystem           TaskScopeKind = 4
)

// String returns the canonical string representation of k.
func (k TaskScopeKind) String() string {
	switch k {
	case TaskScopeProject:
		return "project"
	case TaskScopeProjectAndSharedOutbox:
		return "project_and_shared_outbox"
	case TaskScopeSharedOutbox:
		return "shared_outbox"
	case TaskScopeGlobalSystem:
		return "global_system"
	default:
		return "unknown"
	}
}

// TaskScope describes the authorization scope of a background task.
type TaskScope struct {
	Kind           TaskScopeKind
	Project        string
	OwnerClientID  string
	DerivedWorkDir string
}

// ValidatedTaskScope is an opaque, unforgeable authorization handle minted exclusively
// by ClientAuthorizer.AuthorizeTaskSubmit. Zero value is invalid (Fail-Closed).
type ValidatedTaskScope struct {
	valid      bool
	scope      TaskScope
	originTool string
}

// IsValid reports whether v was minted by AuthorizeTaskSubmit.
func (v ValidatedTaskScope) IsValid() bool {
	return v.valid
}

// Scope returns a copy of the validated TaskScope.
func (v ValidatedTaskScope) Scope() TaskScope {
	return v.scope
}

// OriginTool returns the canonical tool name that submitted the task.
func (v ValidatedTaskScope) OriginTool() string {
	return v.originTool
}

// DerivedWorkDir returns the validated isolated worktree directory (if any).
func (v ValidatedTaskScope) DerivedWorkDir() string {
	return v.scope.DerivedWorkDir
}

func validateDerivedWorkDir(workspaceRoot, project, derivedWorkDir string) (string, error) {
	if strings.TrimSpace(workspaceRoot) == "" {
		return "", errors.New("workspace root is unavailable for derived_work_dir verification")
	}
	proj := strings.TrimSpace(project)
	if proj == "" {
		return "", errors.New("project is required for derived_work_dir verification")
	}
	raw := strings.TrimSpace(derivedWorkDir)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsRune(raw, 0) {
		return "", errors.New("derived_work_dir contains null byte")
	}
	if !filepath.IsAbs(raw) {
		return "", fmt.Errorf("derived_work_dir %q must be an absolute path", derivedWorkDir)
	}
	absRoot, err := filepath.Abs(workspaceRoot)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	resolvedRoot, err := resolveWithMissingSuffix(absRoot)
	if err != nil {
		return "", fmt.Errorf("canonicalize workspace root: %w", err)
	}
	//Why: Bind derived review worktrees under a deterministic per-project subdirectory
	// (<workspace.root>/.workspace-mcp-review/<project-key>/) so a review_code task for
	// project A cannot be misbound to another project's worktree under the shared base.
	projectKey := WorkspaceAlias(proj)
	projectReviewBase := filepath.Join(resolvedRoot, ReviewWorktreeDirName, projectKey)

	resolvedDir, err := resolveWithMissingSuffix(filepath.Clean(raw))
	if err != nil {
		return "", fmt.Errorf("canonicalize derived_work_dir: %w", err)
	}
	if resolvedDir == projectReviewBase || !isWithinRoot(projectReviewBase, resolvedDir) {
		return "", fmt.Errorf("derived_work_dir %q must be strictly under %q", derivedWorkDir, projectReviewBase)
	}
	return resolvedDir, nil
}

// AuthorizeTaskSubmit validates task submission scope and mints an unforgeable ValidatedTaskScope.
func (a *ClientAuthorizer) AuthorizeTaskSubmit(ctx context.Context, scope TaskScope, originTool string) (ValidatedTaskScope, error) {
	if !a.isReady() {
		return ValidatedTaskScope{}, errors.New("authorization denied: authorizer is not initialized")
	}
	tool := strings.TrimSpace(originTool)
	if tool == "" || !a.AuthorizeTool(ctx, tool) {
		return ValidatedTaskScope{}, fmt.Errorf("authorization denied: tool %q is not permitted", originTool)
	}
	spec, ok := a.catalog.Lookup(tool)
	if !ok {
		return ValidatedTaskScope{}, fmt.Errorf("authorization denied: unknown origin tool %q", originTool)
	}
	//Why: Non-read-only tools (both AccessWrite and AccessMixed built-ins such as git_workflow,
	// forge_workflow, bg_task, shared_assets, runtime_ops) can mutate state; read-only roles
	// such as reviewer may only mint ValidatedTaskScope for AccessReadOnly origin tools (e.g. review_code).
	if spec.Access != toolmeta.AccessReadOnly {
		switch spec.Domain {
		case toolmeta.DomainBuiltin:
			if !a.AuthorizeBuiltinWrite(ctx) {
				return ValidatedTaskScope{}, fmt.Errorf("authorization denied: built-in write permission is required for tool %q", originTool)
			}
		case toolmeta.DomainSideload:
			if !a.AuthorizeSideloadWrite(ctx, tool) {
				return ValidatedTaskScope{}, fmt.Errorf("authorization denied: sideload write tool %q is not permitted", originTool)
			}
		default:
			return ValidatedTaskScope{}, fmt.Errorf("authorization denied: unsupported tool domain for %q", originTool)
		}
	}

	normalized := TaskScope{
		Kind:    scope.Kind,
		Project: strings.TrimSpace(scope.Project),
	}

	switch normalized.Kind {
	case TaskScopeProject:
		if normalized.Project == "" || !a.AuthorizeProject(ctx, normalized.Project) {
			return ValidatedTaskScope{}, fmt.Errorf("authorization denied: project %q is not permitted", normalized.Project)
		}
	case TaskScopeProjectAndSharedOutbox:
		if normalized.Project == "" || !a.AuthorizeProject(ctx, normalized.Project) {
			return ValidatedTaskScope{}, fmt.Errorf("authorization denied: project %q is not permitted", normalized.Project)
		}
		if !a.AuthorizeSharedSpaceWrite(ctx) {
			return ValidatedTaskScope{}, errors.New("authorization denied: shared-space write permission is required")
		}
	case TaskScopeSharedOutbox:
		if normalized.Project != "" {
			return ValidatedTaskScope{}, errors.New("authorization denied: shared_outbox scope must not specify a project")
		}
		if !a.AuthorizeSharedSpaceWrite(ctx) {
			return ValidatedTaskScope{}, errors.New("authorization denied: shared-space write permission is required")
		}
	case TaskScopeGlobalSystem:
		//Why: System tasks must only be created via internal system-task paths, never via
		// user-facing AuthorizeTaskSubmit; AllowTaskScope/CanKillTask still support inspecting/killing them.
		return ValidatedTaskScope{}, errors.New("authorization denied: global_system tasks cannot be submitted via user task scope")
	default:
		return ValidatedTaskScope{}, fmt.Errorf("authorization denied: invalid task scope kind %d", scope.Kind)
	}

	if strings.TrimSpace(scope.DerivedWorkDir) != "" {
		if tool != ToolReviewCode || normalized.Kind != TaskScopeProject {
			return ValidatedTaskScope{}, errors.New("authorization denied: derived_work_dir is only permitted for review_code project tasks")
		}
		cleanDir, err := validateDerivedWorkDir(a.workspaceRoot, normalized.Project, scope.DerivedWorkDir)
		if err != nil {
			return ValidatedTaskScope{}, fmt.Errorf("authorization denied: %w", err)
		}
		normalized.DerivedWorkDir = cleanDir
	}

	if a.trustMode == TrustMultiClient {
		clientID, _, ok := a.lookupClient(ctx)
		if !ok {
			return ValidatedTaskScope{}, errors.New("authorization denied: unknown OAuth client")
		}
		//Why: Fail closed if caller supplies a mismatched OwnerClientID instead of silently overwriting it.
		suppliedOwner := strings.TrimSpace(scope.OwnerClientID)
		if suppliedOwner != "" && suppliedOwner != clientID {
			return ValidatedTaskScope{}, fmt.Errorf("authorization denied: owner_client_id %q does not match authenticated client %q", suppliedOwner, clientID)
		}
		normalized.OwnerClientID = clientID
	} else {
		normalized.OwnerClientID = strings.TrimSpace(OAuthClientIDFromContext(ctx))
	}

	//Why: Enforce AllowTaskScope as the single authoritative scope predicate across
	// submission, visibility, log reading, and killing so a client denied bg_task
	// cannot mint tasks it can never inspect or manage.
	if !a.AllowTaskScope(ctx, normalized) {
		return ValidatedTaskScope{}, errors.New("authorization denied: caller is not permitted to access this task scope (bg_task permission required)")
	}

	return ValidatedTaskScope{
		valid:      true,
		scope:      normalized,
		originTool: tool,
	}, nil
}

// AllowTaskScope reports whether the caller in ctx may inspect/wait/read logs for a task in scope.
func (a *ClientAuthorizer) AllowTaskScope(ctx context.Context, scope TaskScope) bool {
	//Why: Require effective bg_task permission so task visibility/read/list/log authorization stays
	// strictly aligned with MCP and Tasks UI tool-level RBAC.
	if !a.isReady() || !a.AuthorizeTool(ctx, ToolBGTask) {
		return false
	}
	clientID := strings.TrimSpace(OAuthClientIDFromContext(ctx))
	if a.trustMode == TrustMultiClient {
		if _, _, ok := a.lookupClient(ctx); !ok {
			return false
		}
	}

	proj := strings.TrimSpace(scope.Project)
	switch scope.Kind {
	case TaskScopeProject:
		return proj != "" && a.AuthorizeProject(ctx, proj)
	case TaskScopeProjectAndSharedOutbox:
		if proj == "" || !a.AuthorizeProject(ctx, proj) || !a.AuthorizeSharedSpaceWrite(ctx) {
			return false
		}
		if a.trustMode == TrustMultiClient {
			return scope.OwnerClientID != "" && scope.OwnerClientID == clientID
		}
		return true
	case TaskScopeSharedOutbox:
		if proj != "" || !a.AuthorizeSharedSpaceWrite(ctx) {
			return false
		}
		if a.trustMode == TrustMultiClient {
			return scope.OwnerClientID != "" && scope.OwnerClientID == clientID
		}
		return true
	case TaskScopeGlobalSystem:
		return proj == "" && a.AuthorizeBuiltinWrite(ctx)
	default:
		return false
	}
}

// CanKillTask reports whether the caller in ctx may terminate a running task in scope.
func (a *ClientAuthorizer) CanKillTask(ctx context.Context, scope TaskScope, originTool string) bool {
	if !a.isReady() || !a.AuthorizeTool(ctx, ToolBGTask) || !a.AllowTaskScope(ctx, scope) {
		return false
	}
	//Why: Validate originTool write capability first across all scopes so unknown origin tools
	// or unpermitted sideload tools cannot bypass checks via AuthorizeBuiltinWrite short-circuiting,
	// and read-only reviewers can never terminate tasks (including their own review_code runs).
	tool := strings.TrimSpace(originTool)
	var canKillOrigin bool
	if tool == "" {
		canKillOrigin = a.AuthorizeBuiltinWrite(ctx)
	} else {
		spec, hasSpec := a.catalog.Lookup(tool)
		if !hasSpec {
			return false
		}
		switch spec.Domain {
		case toolmeta.DomainBuiltin:
			canKillOrigin = a.AuthorizeBuiltinWrite(ctx)
		case toolmeta.DomainSideload:
			canKillOrigin = a.AuthorizeSideloadWrite(ctx, tool)
		default:
			return false
		}
	}
	if !canKillOrigin {
		return false
	}

	switch scope.Kind {
	case TaskScopeProject:
		return true
	case TaskScopeProjectAndSharedOutbox, TaskScopeSharedOutbox:
		return a.AuthorizeSharedSpaceWrite(ctx)
	case TaskScopeGlobalSystem:
		return a.AuthorizeBuiltinWrite(ctx)
	default:
		return false
	}
}
