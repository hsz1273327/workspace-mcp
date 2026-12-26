package security

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestTaskScope_SubmitAllowAndKillMatrix(t *testing.T) {
	wsRoot := t.TempDir()
	inbox := t.TempDir()
	outbox := t.TempDir()

	authz := mustResolveAuthz(t, func(cfg *config.Config) {
		cfg.Workspace.Root = wsRoot
		cfg.Sideload.Assets.InboxDir = inbox
		cfg.Sideload.Assets.OutboxDir = outbox
		cfg.Sideload.Subagent.Enabled = true
		cfg.Sideload.Subagent.ReviewEnabled = true
		cfg.Sideload.Subagent.DockerImage = "pi:latest"

		dev := config.DefaultClientConfig()
		dev.Role = RoleDeveloper
		dev.AllowSharedSpaceWrite = true
		dev.AllowSubagentReview = true

		rev := config.DefaultClientConfig()
		rev.Role = RoleReviewer
		rev.AllowSubagentReview = true
		rev.AllowedProjects = config.AllowlistFromSlice([]string{"github.com/org/repo-a"})

		cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
			"dev": dev,
			"rev": rev,
		}
	})

	devCtx := WithOAuthClientID(context.Background(), "dev")
	revCtx := WithOAuthClientID(context.Background(), "rev")

	// 1. Project task submitted by dev is visible to rev (same project) but rev cannot kill non-review task.
	vProj, err := authz.AuthorizeTaskSubmit(devCtx, TaskScope{
		Kind:    TaskScopeProject,
		Project: "github.com/org/repo-a",
	}, "start_bg")
	if err != nil || !vProj.IsValid() || vProj.Scope().OwnerClientID != "dev" {
		t.Fatalf("AuthorizeTaskSubmit(start_bg): err=%v scope=%+v", err, vProj.Scope())
	}
	if !authz.AllowTaskScope(revCtx, vProj.Scope()) {
		t.Fatal("expected rev to see shared project task in allowed repo-a")
	}
	if authz.CanKillTask(revCtx, vProj.Scope(), "start_bg") {
		t.Fatal("expected rev NOT to kill dev's start_bg task")
	}
	if !authz.CanKillTask(devCtx, vProj.Scope(), "start_bg") {
		t.Fatal("expected dev to kill start_bg task")
	}

	// 1b. Reviewer must NOT mint ValidatedTaskScope for AccessMixed built-in tools (e.g. git_workflow).
	if _, err := authz.AuthorizeTaskSubmit(revCtx, TaskScope{
		Kind:    TaskScopeProject,
		Project: "github.com/org/repo-a",
	}, "git_workflow"); err == nil {
		t.Fatal("expected reviewer to be denied AuthorizeTaskSubmit for AccessMixed tool git_workflow")
	}

	// 2. review_code with valid DerivedWorkDir under .workspace-mcp-review/<project-key>/
	projKeyA := WorkspaceAlias("github.com/org/repo-a")
	wtDir := filepath.Join(wsRoot, ReviewWorktreeDirName, projKeyA, "rev-42")
	vRev, err := authz.AuthorizeTaskSubmit(revCtx, TaskScope{
		Kind:           TaskScopeProject,
		Project:        "github.com/org/repo-a",
		DerivedWorkDir: wtDir,
	}, ToolReviewCode)
	if err != nil || !vRev.IsValid() || vRev.DerivedWorkDir() == "" {
		t.Fatalf("AuthorizeTaskSubmit(review_code): err=%v v=%+v", err, vRev)
	}
	if authz.CanKillTask(revCtx, vRev.Scope(), ToolReviewCode) {
		t.Fatal("expected read-only rev NOT to kill its own review_code task")
	}
	projKeyB := WorkspaceAlias("github.com/org/repo-b")
	if _, err := authz.AuthorizeTaskSubmit(revCtx, TaskScope{
		Kind:           TaskScopeProject,
		Project:        "github.com/org/repo-a",
		DerivedWorkDir: filepath.Join(wsRoot, ReviewWorktreeDirName, projKeyB, "rev-99"),
	}, ToolReviewCode); err == nil {
		t.Fatal("expected cross-project DerivedWorkDir to be rejected")
	}

	// 3. DerivedWorkDir rejected for non-review_code tool or outside .workspace-mcp-review/
	if _, err := authz.AuthorizeTaskSubmit(devCtx, TaskScope{
		Kind:           TaskScopeProject,
		Project:        "github.com/org/repo-a",
		DerivedWorkDir: wtDir,
	}, "start_bg"); err == nil {
		t.Fatal("expected DerivedWorkDir rejected for start_bg")
	}
	if _, err := authz.AuthorizeTaskSubmit(revCtx, TaskScope{
		Kind:           TaskScopeProject,
		Project:        "github.com/org/repo-a",
		DerivedWorkDir: filepath.Join(wsRoot, "github.com", "org", "repo-a"),
	}, ToolReviewCode); err == nil {
		t.Fatal("expected DerivedWorkDir outside .workspace-mcp-review rejected")
	}

	// 3b. Mismatched OwnerClientID must fail closed in TrustMultiClient.
	if _, err := authz.AuthorizeTaskSubmit(devCtx, TaskScope{
		Kind:          TaskScopeProject,
		Project:       "github.com/org/repo-a",
		OwnerClientID: "rev",
	}, "start_bg"); err == nil {
		t.Fatal("expected mismatched OwnerClientID to be rejected")
	}

	// 4. SharedOutbox scope isolated by OwnerClientID and requires shared space write.
	vOut, err := authz.AuthorizeTaskSubmit(devCtx, TaskScope{
		Kind: TaskScopeSharedOutbox,
	}, ToolSharedAssets)
	if err != nil || !vOut.IsValid() {
		t.Fatalf("AuthorizeTaskSubmit(shared_outbox): err=%v", err)
	}
	if !authz.AllowTaskScope(devCtx, vOut.Scope()) {
		t.Fatal("expected dev to see its own shared_outbox task")
	}
	if authz.AllowTaskScope(revCtx, vOut.Scope()) {
		t.Fatal("expected rev NOT to see dev's shared_outbox task")
	}

	// 5. GlobalSystem scope is unconditionally rejected by AuthorizeTaskSubmit,
	// while AllowTaskScope/CanKillTask remain available for existing internal system tasks.
	if _, err := authz.AuthorizeTaskSubmit(devCtx, TaskScope{
		Kind: TaskScopeGlobalSystem,
	}, "runtime_ops"); err == nil {
		t.Fatal("expected AuthorizeTaskSubmit(global_system) to be unconditionally rejected")
	}
	sysScope := TaskScope{Kind: TaskScopeGlobalSystem}
	if authz.AllowTaskScope(revCtx, sysScope) {
		t.Fatal("expected rev NOT to see global_system task")
	}
	if !authz.AllowTaskScope(devCtx, sysScope) {
		t.Fatal("expected dev to see global_system task")
	}
	if !authz.CanKillTask(devCtx, sysScope, "") {
		t.Fatal("expected dev to kill existing global_system task with empty origin")
	}
	if authz.CanKillTask(devCtx, vProj.Scope(), "unknown_tool_xyz") {
		t.Fatal("expected unknown non-empty originTool to be denied by CanKillTask")
	}
}

func TestPathGuard_StringAllowlistDenyAll(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := NewPathGuard(wsRoot, config.DenyAllAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard(DenyAll): %v", err)
	}
	if guard.IsProjectAllowed("github.com/org/repo") {
		t.Fatal("expected DenyAllAllowlist to deny every project")
	}
	if _, err := guard.Resolve(""); err == nil {
		t.Fatal("expected Resolve(\"\") to fail closed under DenyAllAllowlist")
	}
}

func TestTaskScope_SubmitRequiresBGTaskParity(t *testing.T) {
	wsRoot := t.TempDir()
	authz := mustResolveAuthz(t, func(cfg *config.Config) {
		cfg.Workspace.Root = wsRoot
		cfg.Sideload.Subagent.Enabled = true
		cfg.Sideload.Subagent.ReviewEnabled = true
		cfg.Sideload.Subagent.DockerImage = "pi:latest"

		noBG := config.DefaultClientConfig()
		noBG.AllowSubagentReview = true
		noBG.AllowedTools = config.AllowlistFromSlice([]string{ToolReviewCode})
		cfg.Auth.OAuth.Builtin.Clients = map[string]config.BuiltinOAuthClientConfig{
			"rev-no-bg": noBG,
		}
	})
	ctx := WithOAuthClientID(context.Background(), "rev-no-bg")
	if _, err := authz.AuthorizeTaskSubmit(ctx, TaskScope{
		Kind:    TaskScopeProject,
		Project: "github.com/org/repo-a",
	}, ToolReviewCode); err == nil {
		t.Fatal("expected AuthorizeTaskSubmit to fail when caller lacks bg_task permission")
	}
}
