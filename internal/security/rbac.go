package security

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

const (
	// RoleReviewer permits read-only repository, inbox, and background-task inspection tools.
	// Multiple reviewer clients may coexist in a single workspace-mcp instance.
	RoleReviewer = "reviewer"
	// RoleDeveloper permits full workspace and control-plane development tools (excluding
	// shared-space write actions shared_assets(action="export"|"sync", target="outbox")
	// unless allow_shared_space_write=true).
	// At most one write-capable client is permitted per workspace-mcp instance.
	RoleDeveloper = "developer"
)

var reviewerPresetTools = []string{
	"list_workspaces",
	"list_dir",
	"read_file",
	"read_media",
	"search_code",
	// git_workflow is read-only for status/diff/log/show/branch_list/tag_list/rev_parse;
	// all mutating actions (clone, commit, push, etc.) require write capability inside the handler.
	"git_workflow",
	// forge_workflow is read-only for list/view/checks/verify_gate/auth_status actions;
	// all mutating actions require write capability inside the tool handler.
	"forge_workflow",
	// shared_assets is read-only for action="list"; write actions ("import", "sync" inbox)
	// require write capability, and shared-space write actions ("export", "sync" outbox)
	// require explicit allow_shared_space_write=true inside the tool handler.
	"shared_assets",
	// bg_task is read-only for action="list"|"wait"; action="kill" requires write capability
	// inside the tool handler.
	"bg_task",
	// create_preview_link is read-only for workspace paths; the container_path branch is
	// separately gated on run_bash capability inside the tool handler.
	"create_preview_link",
	// runtime_ops is read-only for action="diagnostics"; action="gc" requires write capability
	// inside the tool handler.
	"runtime_ops",
}

var developerExtraTools = []string{
	"apply_patch",
	"run_bash",
	"run_python",
	"start_bg",
	"devcontainer_control",
}

const (
	ToolSharedAssets     = "shared_assets"
	ToolReviewCode       = "review_code"
	ToolDispatchSubagent = "dispatch_subagent"
)

var reviewerPresetToolSet = buildToolSet(reviewerPresetTools)

var knownToolsSet = buildKnownToolsSet()

func buildToolSet(names []string) map[string]struct{} {
	m := make(map[string]struct{}, len(names))
	for _, n := range names {
		m[n] = struct{}{}
	}
	return m
}

func buildKnownToolsSet() map[string]struct{} {
	m := make(map[string]struct{}, len(reviewerPresetTools)+len(developerExtraTools)+2)
	for _, t := range reviewerPresetTools {
		m[t] = struct{}{}
	}
	for _, t := range developerExtraTools {
		m[t] = struct{}{}
	}
	m[ToolReviewCode] = struct{}{}
	m[ToolDispatchSubagent] = struct{}{}
	return m
}

// IsReadOnlyTool reports whether name is a read-only inspection or code-review tool.
func IsReadOnlyTool(name string) bool {
	trimmed := strings.TrimSpace(name)
	if trimmed == ToolReviewCode {
		return true
	}
	_, ok := reviewerPresetToolSet[trimmed]
	return ok
}

// IsWriteTool reports whether name is a recognized non-read-only tool.
func IsWriteTool(name string) bool {
	trimmed := strings.TrimSpace(name)
	return IsKnownToolName(trimmed) && !IsReadOnlyTool(trimmed)
}

// IsSharedSpaceWriteTool reports whether name is a tool that can perform
// shared-space write/push operations gated by allow_shared_space_write=true.
func IsSharedSpaceWriteTool(name string) bool {
	return strings.TrimSpace(name) == ToolSharedAssets
}

// IsKnownToolName reports whether name is a recognized workspace-mcp tool name.
func IsKnownToolName(name string) bool {
	_, ok := knownToolsSet[strings.TrimSpace(name)]
	return ok
}

// ClientPolicy configures per-client tool and project authorization rules
// keyed by built-in OAuth client_id.
type ClientPolicy struct {
	Role                  string
	AllowedTools          []string
	DeniedTools           []string
	AllowedProjects       []string
	AllowSharedSpaceWrite bool
	AllowSubagentReview   bool
	AllowSubagentDispatch bool
	MaxBGWaitTimeout      time.Duration
}

type compiledClientPolicy struct {
	hasToolAllowlist      bool
	allowedTools          map[string]struct{}
	deniedTools           map[string]struct{}
	allowedProjects       []string
	allowSharedSpaceWrite bool
	allowSubagentReview   bool
	allowSubagentDispatch bool
	maxBGWaitTimeout      time.Duration
}

func (p compiledClientPolicy) allowsTool(trimmedTool string) bool {
	if _, denied := p.deniedTools[trimmedTool]; denied {
		return false
	}
	if trimmedTool == ToolReviewCode && !p.allowSubagentReview {
		return false
	}
	if trimmedTool == ToolDispatchSubagent && !p.allowSubagentDispatch {
		return false
	}
	if p.hasToolAllowlist {
		_, allowed := p.allowedTools[trimmedTool]
		return allowed
	}
	return true
}

func (p compiledClientPolicy) allowsSharedSpaceWrite() bool {
	return p.allowSharedSpaceWrite && p.allowsTool(ToolSharedAssets)
}

func (p compiledClientPolicy) hasWriteCapability() bool {
	if p.allowsSharedSpaceWrite() {
		return true
	}
	for tool := range knownToolsSet {
		if IsWriteTool(tool) && p.allowsTool(tool) {
			return true
		}
	}
	return false
}

// ClientAuthorizer evaluates per-client RBAC policies for MCP tools and projects.
// When nil or initialized with zero policies, all checks are permitted for backwards compatibility.
// When initialized with policies, any non-empty client_id not present in the policy map
// is denied (fail-closed), while an empty client_id is permitted because it can only occur
// when per-client identity is intentionally absent (local_dev_bypass returns a nil authorizer).
// Config.Validate and resolveAuthorizer reject auth.oauth.builtin.clients combined with
// Cloudflare Access or external OAuth modes, so an empty client_id can never silently bypass
// configured per-client policies.
type ClientAuthorizer struct {
	policies map[string]compiledClientPolicy
}

// NewClientAuthorizerFromConfig builds a ClientAuthorizer from built-in OAuth per-client
// RBAC configuration. It returns nil when no per-client policies are configured or when
// authentication is disabled via local_dev_bypass.
func NewClientAuthorizerFromConfig(cfg *config.Config) (*ClientAuthorizer, error) {
	if cfg == nil || len(cfg.Auth.OAuth.Builtin.Clients) == 0 {
		return nil, nil
	}
	if cfg.Auth.LocalDevBypass {
		return nil, nil
	}
	authMode := strings.ToLower(strings.TrimSpace(cfg.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	provider := strings.ToLower(strings.TrimSpace(cfg.Auth.OAuth.Provider))
	if provider == "" {
		provider = "builtin"
	}
	if authMode != "oauth" || provider != "builtin" {
		return nil, fmt.Errorf("per-client RBAC under auth.oauth.builtin.clients requires auth.mode=oauth and auth.oauth.provider=builtin (got mode=%q provider=%q)", authMode, provider)
	}
	policies := make(map[string]ClientPolicy, len(cfg.Auth.OAuth.Builtin.Clients))
	for rawID, c := range cfg.Auth.OAuth.Builtin.Clients {
		policies[strings.TrimSpace(rawID)] = ClientPolicy{
			Role:                  c.Role,
			AllowedTools:          c.AllowedTools,
			DeniedTools:           c.DeniedTools,
			AllowedProjects:       c.AllowedProjects,
			AllowSharedSpaceWrite: c.AllowSharedSpaceWrite,
			AllowSubagentReview:   c.AllowSubagentReview,
			AllowSubagentDispatch: c.AllowSubagentDispatch,
			MaxBGWaitTimeout:      c.MaxBGWaitTimeout.Duration,
		}
	}
	return NewClientAuthorizer(policies)
}

// NewClientAuthorizer validates and compiles per-client authorization policies,
// enforcing at most one write-capable client per workspace-mcp instance.
func NewClientAuthorizer(policies map[string]ClientPolicy) (*ClientAuthorizer, error) {
	if len(policies) == 0 {
		return &ClientAuthorizer{}, nil
	}

	compiled := make(map[string]compiledClientPolicy, len(policies))
	var writeClients []string

	for rawID, p := range policies {
		clientID := strings.TrimSpace(rawID)
		if clientID == "" {
			return nil, fmt.Errorf("rbac client_id cannot be empty")
		}
		role := strings.ToLower(strings.TrimSpace(p.Role))
		switch role {
		case "", RoleReviewer, RoleDeveloper:
		default:
			return nil, fmt.Errorf("client %q has invalid role %q (must be reviewer or developer)", clientID, p.Role)
		}
		if role == RoleReviewer && p.AllowSharedSpaceWrite {
			return nil, fmt.Errorf("client %q cannot set allow_shared_space_write=true with role %q", clientID, role)
		}
		if role == RoleReviewer && p.AllowSubagentDispatch {
			return nil, fmt.Errorf("client %q cannot set allow_subagent_dispatch=true with role %q", clientID, role)
		}
		if p.MaxBGWaitTimeout < 0 {
			return nil, fmt.Errorf("client %q max_bg_wait_timeout cannot be negative", clientID)
		}

		allowedList := make([]string, 0, len(p.AllowedTools))
		for _, rawTool := range p.AllowedTools {
			t := strings.TrimSpace(rawTool)
			if t == "" {
				continue
			}
			if !IsKnownToolName(t) {
				return nil, fmt.Errorf("client %q has unknown allowed_tools entry %q", clientID, rawTool)
			}
			allowedList = append(allowedList, t)
		}
		if role != "" && len(allowedList) > 0 {
			return nil, fmt.Errorf("client %q cannot specify both role %q and allowed_tools", clientID, role)
		}

		denied := make(map[string]struct{}, len(p.DeniedTools))
		for _, rawTool := range p.DeniedTools {
			t := strings.TrimSpace(rawTool)
			if t == "" {
				continue
			}
			if !IsKnownToolName(t) {
				return nil, fmt.Errorf("client %q has unknown denied_tools entry %q", clientID, rawTool)
			}
			denied[t] = struct{}{}
		}

		var projects []string
		seenProj := make(map[string]struct{}, len(p.AllowedProjects))
		for _, rawProj := range p.AllowedProjects {
			norm, err := NormalizeAllowedProjectEntry(rawProj)
			if err != nil {
				return nil, fmt.Errorf("client %q has invalid allowed_projects entry %q: %w", clientID, rawProj, err)
			}
			if norm == "" {
				continue
			}
			if _, dup := seenProj[norm]; !dup {
				seenProj[norm] = struct{}{}
				projects = append(projects, norm)
			}
		}

		cp := compiledClientPolicy{
			deniedTools:           denied,
			allowedProjects:       projects,
			allowSharedSpaceWrite: p.AllowSharedSpaceWrite,
			allowSubagentReview:   p.AllowSubagentReview,
			allowSubagentDispatch: p.AllowSubagentDispatch,
			maxBGWaitTimeout:      p.MaxBGWaitTimeout,
		}
		switch {
		case len(allowedList) > 0:
			cp.hasToolAllowlist = true
			cp.allowedTools = make(map[string]struct{}, len(allowedList)+3)
			for _, t := range allowedList {
				cp.allowedTools[t] = struct{}{}
			}
			if p.AllowSharedSpaceWrite {
				cp.allowedTools[ToolSharedAssets] = struct{}{}
			}
			if p.AllowSubagentReview {
				cp.allowedTools[ToolReviewCode] = struct{}{}
			}
			if p.AllowSubagentDispatch {
				cp.allowedTools[ToolDispatchSubagent] = struct{}{}
			}
		case role == RoleReviewer:
			cp.hasToolAllowlist = true
			cp.allowedTools = make(map[string]struct{}, len(reviewerPresetTools)+1)
			for _, t := range reviewerPresetTools {
				cp.allowedTools[t] = struct{}{}
			}
			if p.AllowSubagentReview {
				cp.allowedTools[ToolReviewCode] = struct{}{}
			}
		case role == RoleDeveloper:
			// Developer permits all standard workspace & control-plane tools;
			// shared-space write tools remain default-deny unless AllowSharedSpaceWrite is true.
			cp.hasToolAllowlist = false
		}

		if cp.hasWriteCapability() {
			writeClients = append(writeClients, clientID)
		}
		compiled[clientID] = cp
	}

	if len(writeClients) > 1 {
		sort.Strings(writeClients)
		return nil, fmt.Errorf("at most one write-capable client is permitted per workspace-mcp instance (found %d: %s); assign role \"reviewer\" or read-only allowed_tools to additional clients", len(writeClients), strings.Join(writeClients, ", "))
	}

	return &ClientAuthorizer{policies: compiled}, nil
}

// Enabled reports whether any per-client RBAC policies are configured.
func (a *ClientAuthorizer) Enabled() bool {
	return a != nil && len(a.policies) > 0
}

// AllowTool reports whether clientID is permitted to see and invoke toolName.
func (a *ClientAuthorizer) AllowTool(clientID, toolName string) bool {
	if !a.Enabled() || strings.TrimSpace(clientID) == "" {
		return true
	}
	trimmedTool := strings.TrimSpace(toolName)
	if trimmedTool == "" {
		return false
	}
	p, ok := a.policies[clientID]
	if !ok {
		return false
	}
	return p.allowsTool(trimmedTool)
}

// AuthorizeTool reports whether the authenticated client attached to ctx may invoke toolName.
// When RBAC is disabled or no authenticated client_id is present, it returns true.
func (a *ClientAuthorizer) AuthorizeTool(ctx context.Context, toolName string) bool {
	if !a.Enabled() {
		return true
	}
	clientID := OAuthClientIDFromContext(ctx)
	if strings.TrimSpace(clientID) == "" {
		return true
	}
	return a.AllowTool(clientID, toolName)
}

// AllowWrite reports whether clientID holds write capability (i.e. is not a read-only client).
func (a *ClientAuthorizer) AllowWrite(clientID string) bool {
	if !a.Enabled() || strings.TrimSpace(clientID) == "" {
		return true
	}
	p, ok := a.policies[clientID]
	if !ok {
		return false
	}
	return p.hasWriteCapability()
}

// AuthorizeWrite reports whether the authenticated client attached to ctx holds write capability.
func (a *ClientAuthorizer) AuthorizeWrite(ctx context.Context) bool {
	if !a.Enabled() {
		return true
	}
	clientID := OAuthClientIDFromContext(ctx)
	if strings.TrimSpace(clientID) == "" {
		return true
	}
	return a.AllowWrite(clientID)
}

// AllowSharedSpaceWrite reports whether clientID is permitted to perform shared-space write
// operations (shared_assets action="export" or action="sync" with target="outbox").
func (a *ClientAuthorizer) AllowSharedSpaceWrite(clientID string) bool {
	if !a.Enabled() || strings.TrimSpace(clientID) == "" {
		return true
	}
	p, ok := a.policies[clientID]
	if !ok {
		return false
	}
	return p.allowsSharedSpaceWrite()
}

// AuthorizeSharedSpaceWrite reports whether the authenticated client attached to ctx may
// perform shared-space write operations.
func (a *ClientAuthorizer) AuthorizeSharedSpaceWrite(ctx context.Context) bool {
	if !a.Enabled() {
		return true
	}
	clientID := OAuthClientIDFromContext(ctx)
	if strings.TrimSpace(clientID) == "" {
		return true
	}
	return a.AllowSharedSpaceWrite(clientID)
}

// HasProjectRestriction reports whether clientID has a per-client allowed_projects restriction
// (or is an unknown client_id when RBAC policies are active).
func (a *ClientAuthorizer) HasProjectRestriction(clientID string) bool {
	if !a.Enabled() || strings.TrimSpace(clientID) == "" {
		return false
	}
	p, ok := a.policies[clientID]
	if !ok {
		return true
	}
	return len(p.allowedProjects) > 0
}

// AllowProject reports whether clientID is permitted to access the canonical
// "<host>/<owner>/<repo>" projectID.
func (a *ClientAuthorizer) AllowProject(clientID, projectID string) bool {
	if !a.Enabled() || strings.TrimSpace(clientID) == "" {
		return true
	}
	p, ok := a.policies[clientID]
	if !ok {
		return false
	}
	return MatchAllowedProject(projectID, p.allowedProjects)
}

// MaxBGWaitTimeout returns the optional per-client soft cap for bg_task(action="wait"),
// or 0 when no per-client override is configured.
func (a *ClientAuthorizer) MaxBGWaitTimeout(clientID string) time.Duration {
	if !a.Enabled() || strings.TrimSpace(clientID) == "" {
		return 0
	}
	p, ok := a.policies[strings.TrimSpace(clientID)]
	if !ok {
		return 0
	}
	return p.maxBGWaitTimeout
}
