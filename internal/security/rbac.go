package security

import (
	"fmt"
	"strings"
)

const (
	// RoleReadOnly permits read-only repository, inbox, and background-task inspection tools.
	RoleReadOnly = "readonly"
	// RoleDeveloper permits readonly tools plus workspace execution, devcontainer lifecycle,
	// asset import/sync, and preview link creation (excludes control-plane CLI & clone_repo).
	RoleDeveloper = "developer"
	// RoleAdmin permits all registered tools unless explicitly denied in denied_tools.
	RoleAdmin = "admin"
)

var readOnlyPresetTools = []string{
	"list_workspaces",
	"list_dir",
	"read_file",
	"read_image",
	"read_audio",
	"search_code",
	"git_status",
	"list_inbox",
	"list_bg",
	"poll_bg",
	"wait_bg",
}

var developerExtraTools = []string{
	"run_bash",
	"run_python",
	"start_bg",
	"kill_bg",
	"devcontainer_control",
	"import_asset",
	"sync_inbox",
	"create_preview_link",
}

var adminExtraTools = []string{
	"clone_repo",
	"run_control_cli",
}

var sharedSpaceWriteTools = []string{
	"export_asset",
	"sync_outbox",
}

var sharedSpaceWriteToolSet = map[string]struct{}{
	"export_asset": {},
	"sync_outbox":  {},
}

var knownToolsSet = buildKnownToolsSet()

func buildKnownToolsSet() map[string]struct{} {
	m := make(map[string]struct{}, len(readOnlyPresetTools)+len(developerExtraTools)+len(adminExtraTools)+len(sharedSpaceWriteTools))
	for _, t := range readOnlyPresetTools {
		m[t] = struct{}{}
	}
	for _, t := range developerExtraTools {
		m[t] = struct{}{}
	}
	for _, t := range adminExtraTools {
		m[t] = struct{}{}
	}
	for _, t := range sharedSpaceWriteTools {
		m[t] = struct{}{}
	}
	return m
}

// IsSharedSpaceWriteTool reports whether name is a shared-space write/push tool
// gated by explicit per-client write permission (default-deny).
func IsSharedSpaceWriteTool(name string) bool {
	_, ok := sharedSpaceWriteToolSet[strings.TrimSpace(name)]
	return ok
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
}

type compiledClientPolicy struct {
	hasToolAllowlist      bool
	allowedTools          map[string]struct{}
	deniedTools           map[string]struct{}
	allowedProjects       []string
	allowSharedSpaceWrite bool
}

// ClientAuthorizer evaluates per-client RBAC policies for MCP tools and projects.
// When nil or initialized with zero policies, all checks are permitted for backwards compatibility.
// When initialized with policies, any non-empty client_id not present in the policy map
// is denied (fail-closed), while an empty client_id (non-built-in OAuth auth modes) is permitted.
type ClientAuthorizer struct {
	policies map[string]compiledClientPolicy
}

// NewClientAuthorizer validates and compiles per-client authorization policies.
func NewClientAuthorizer(policies map[string]ClientPolicy) (*ClientAuthorizer, error) {
	if len(policies) == 0 {
		return &ClientAuthorizer{}, nil
	}

	compiled := make(map[string]compiledClientPolicy, len(policies))
	for rawID, p := range policies {
		clientID := strings.TrimSpace(rawID)
		if clientID == "" {
			return nil, fmt.Errorf("rbac client_id cannot be empty")
		}
		role := strings.ToLower(strings.TrimSpace(p.Role))
		switch role {
		case "", RoleReadOnly, RoleDeveloper, RoleAdmin:
		default:
			return nil, fmt.Errorf("client %q has invalid role %q (must be readonly, developer, or admin)", clientID, p.Role)
		}
		if role == RoleReadOnly && p.AllowSharedSpaceWrite {
			return nil, fmt.Errorf("client %q cannot set allow_shared_space_write=true with role %q", clientID, role)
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
		}
		switch {
		case len(allowedList) > 0:
			cp.hasToolAllowlist = true
			cp.allowedTools = make(map[string]struct{}, len(allowedList))
			for _, t := range allowedList {
				cp.allowedTools[t] = struct{}{}
			}
			if p.AllowSharedSpaceWrite {
				for _, t := range sharedSpaceWriteTools {
					cp.allowedTools[t] = struct{}{}
				}
			}
		case role == RoleReadOnly:
			cp.hasToolAllowlist = true
			cp.allowedTools = make(map[string]struct{}, len(readOnlyPresetTools))
			for _, t := range readOnlyPresetTools {
				cp.allowedTools[t] = struct{}{}
			}
		case role == RoleDeveloper:
			cp.hasToolAllowlist = true
			cp.allowedTools = make(map[string]struct{}, len(readOnlyPresetTools)+len(developerExtraTools)+len(sharedSpaceWriteTools))
			for _, t := range readOnlyPresetTools {
				cp.allowedTools[t] = struct{}{}
			}
			for _, t := range developerExtraTools {
				cp.allowedTools[t] = struct{}{}
			}
			if p.AllowSharedSpaceWrite {
				for _, t := range sharedSpaceWriteTools {
					cp.allowedTools[t] = struct{}{}
				}
			}
		}

		compiled[clientID] = cp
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
	if _, denied := p.deniedTools[trimmedTool]; denied {
		return false
	}
	if p.hasToolAllowlist {
		_, allowed := p.allowedTools[trimmedTool]
		return allowed
	}
	// Default-deny shared-space write tools for clients without explicit write grant.
	if IsSharedSpaceWriteTool(trimmedTool) && !p.allowSharedSpaceWrite {
		return false
	}
	return true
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
