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

func validateDerivedWorkDir(workspaceRoot, derivedWorkDir string) (string, error) {
	if strings.TrimSpace(workspaceRoot) == "" {
		return "", errors.New("workspace root is unavailable for derived_work_dir verification")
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
	reviewBase := filepath.Join(resolvedRoot, ReviewWorktreeDirName)

	resolvedDir, err := resolveWithMissingSuffix(filepath.Clean(raw))
	if err != nil {
		return "", fmt.Errorf("canonicalize derived_work_dir: %w", err)
	}
	//Why: review_code worktrees must live strictly beneath <workspace.root>/.workspace-mcp-review/
	// (never the base dir itself and never escaping via symlink/traversal).
	if resolvedDir == reviewBase || !isWithinRoot(reviewBase, resolvedDir) {
		return "", fmt.Errorf("derived_work_dir %q must be strictly under %q", derivedWorkDir, reviewBase)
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
	if spec.Domain == toolmeta.DomainSideload && spec.Access == toolmeta.AccessWrite && !a.AuthorizeSideloadWrite(ctx, tool) {
		return ValidatedTaskScope{}, fmt.Errorf("authorization denied: sideload write tool %q is not permitted", originTool)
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
		if normalized.Project != "" {
			return ValidatedTaskScope{}, errors.New("authorization denied: global_system scope must not specify a project")
		}
		if !a.AuthorizeBuiltinWrite(ctx) {
			return ValidatedTaskScope{}, errors.New("authorization denied: built-in write permission is required for global system tasks")
		}
	default:
		return ValidatedTaskScope{}, fmt.Errorf("authorization denied: invalid task scope kind %d", scope.Kind)
	}

	if strings.TrimSpace(scope.DerivedWorkDir) != "" {
		if tool != ToolReviewCode || normalized.Kind != TaskScopeProject {
			return ValidatedTaskScope{}, errors.New("authorization denied: derived_work_dir is only permitted for review_code project tasks")
		}
		cleanDir, err := validateDerivedWorkDir(a.workspaceRoot, scope.DerivedWorkDir)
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
		normalized.OwnerClientID = clientID
	} else {
		normalized.OwnerClientID = strings.TrimSpace(OAuthClientIDFromContext(ctx))
	}

	return ValidatedTaskScope{
		valid:      true,
		scope:      normalized,
		originTool: tool,
	}, nil
}

// AllowTaskScope reports whether the caller in ctx may inspect/wait/read logs for a task in scope.
func (a *ClientAuthorizer) AllowTaskScope(ctx context.Context, scope TaskScope) bool {
	if !a.isReady() {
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
	tool := strings.TrimSpace(originTool)
	spec, hasSpec := a.catalog.Lookup(tool)

	switch scope.Kind {
	case TaskScopeProject:
		if a.AuthorizeBuiltinWrite(ctx) {
			return true
		}
		if tool == ToolReviewCode {
			if a.trustMode == TrustMultiClient {
				clientID := strings.TrimSpace(OAuthClientIDFromContext(ctx))
				return scope.OwnerClientID != "" && scope.OwnerClientID == clientID && a.AuthorizeTool(ctx, ToolReviewCode)
			}
			return a.AuthorizeTool(ctx, ToolReviewCode)
		}
		if hasSpec && spec.Domain == toolmeta.DomainSideload && spec.Access == toolmeta.AccessWrite {
			return a.AuthorizeSideloadWrite(ctx, tool)
		}
		return false
	case TaskScopeProjectAndSharedOutbox, TaskScopeSharedOutbox:
		if !a.AuthorizeSharedSpaceWrite(ctx) {
			return false
		}
		if hasSpec && spec.Domain == toolmeta.DomainSideload && spec.Access == toolmeta.AccessWrite {
			return a.AuthorizeSideloadWrite(ctx, tool)
		}
		return true
	case TaskScopeGlobalSystem:
		return a.AuthorizeBuiltinWrite(ctx)
	default:
		return false
	}
}
