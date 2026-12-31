package config

import (
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

// SideloadToolFacts carries raw, immutable per-tool configuration facts consumed by
// internal/security to derive implicit-inheritance policies without duplicating parsing.
type SideloadToolFacts struct {
	BaseURL          string
	Methods          []string
	HasSecretHeaders bool
	AllowPrivateDNS  bool
	IsCustomAPI      bool
}

func (f SideloadToolFacts) clone() SideloadToolFacts {
	cp := f
	if len(f.Methods) > 0 {
		cp.Methods = make([]string, len(f.Methods))
		copy(cp.Methods, f.Methods)
	}
	return cp
}

// ClientPolicyView exposes immutable raw per-client configuration facts with zero
// exported mutable slices or maps.
type ClientPolicyView struct {
	role                  string
	allowedTools          StringAllowlist
	sideloadAllowedTools  StringAllowlist
	deniedTools           []string
	allowedProjects       StringAllowlist
	allowSharedSpaceWrite bool
	allowSubagentReview   bool
	allowSubagentDispatch bool
	maxBGWaitTimeout      time.Duration
}

// Role returns the configured client role ("", "reviewer", or "developer").
func (v ClientPolicyView) Role() string { return v.role }

// AllowedTools returns the three-state built-in tool allowlist.
func (v ClientPolicyView) AllowedTools() StringAllowlist { return v.allowedTools.Clone() }

// SideloadAllowedTools returns the three-state sideload tool allowlist.
func (v ClientPolicyView) SideloadAllowedTools() StringAllowlist {
	return v.sideloadAllowedTools.Clone()
}

// DeniedTools returns a defensive copy of the client's denied tool names.
func (v ClientPolicyView) DeniedTools() []string {
	if len(v.deniedTools) == 0 {
		return nil
	}
	cp := make([]string, len(v.deniedTools))
	copy(cp, v.deniedTools)
	return cp
}

// AllowedProjects returns the three-state per-client project allowlist.
func (v ClientPolicyView) AllowedProjects() StringAllowlist { return v.allowedProjects.Clone() }

// AllowSharedSpaceWrite reports whether shared-space write is opted in for this client.
func (v ClientPolicyView) AllowSharedSpaceWrite() bool { return v.allowSharedSpaceWrite }

// AllowSubagentReview reports whether review_code is opted in for this client.
func (v ClientPolicyView) AllowSubagentReview() bool { return v.allowSubagentReview }

// AllowSubagentDispatch reports whether dispatch_subagent is opted in for this client.
func (v ClientPolicyView) AllowSubagentDispatch() bool { return v.allowSubagentDispatch }

// MaxBGWaitTimeout returns the per-client bg_task wait timeout cap (0 if unset).
func (v ClientPolicyView) MaxBGWaitTimeout() time.Duration { return v.maxBGWaitTimeout }

// PolicyView is the immutable raw-fact projection passed from Stage A (internal/config)
// to Stage B (internal/security.NewAuthorizerFromPolicyView).
// Zero value PolicyView{} is invalid and rejected Fail-Closed by Stage B.
type PolicyView struct {
	valid                    bool
	planFingerprint          [32]byte
	catalog                  *toolmeta.Catalog
	configuredEnabled        toolmeta.EnabledSet
	authMode                 string
	oauthProvider            string
	localDevBypass           bool
	workspaceRoot            string
	workspaceAllowedProjects StringAllowlist
	clientIDs                []string
	clients                  map[string]ClientPolicyView
	sideloadFacts            map[string]SideloadToolFacts
	mcpServerPrefixes        []string
}

// IsValid reports whether v was constructed by a sealed RuntimePlan.
func (v PolicyView) IsValid() bool { return v.valid }

// PlanFingerprint returns the SHA-256 fingerprint of the sealed RuntimePlan.
func (v PolicyView) PlanFingerprint() [32]byte { return v.planFingerprint }

// Catalog returns the immutable global tool catalog.
func (v PolicyView) Catalog() *toolmeta.Catalog { return v.catalog }

// ConfiguredEnabled returns the deployment-level enabled tool set.
func (v PolicyView) ConfiguredEnabled() toolmeta.EnabledSet { return v.configuredEnabled }

// AuthMode returns the normalized auth.mode string.
func (v PolicyView) AuthMode() string { return v.authMode }

// OAuthProvider returns the normalized auth.oauth.provider string.
func (v PolicyView) OAuthProvider() string { return v.oauthProvider }

// LocalDevBypass reports whether auth.local_dev_bypass is enabled.
func (v PolicyView) LocalDevBypass() bool { return v.localDevBypass }

// WorkspaceRoot returns the canonical workspace root path.
func (v PolicyView) WorkspaceRoot() string { return v.workspaceRoot }

// WorkspaceAllowedProjects returns the global workspace.allowed_projects allowlist.
func (v PolicyView) WorkspaceAllowedProjects() StringAllowlist {
	return v.workspaceAllowedProjects.Clone()
}

// ClientIDs returns a sorted defensive copy of configured built-in OAuth client IDs.
func (v PolicyView) ClientIDs() []string {
	if len(v.clientIDs) == 0 {
		return nil
	}
	cp := make([]string, len(v.clientIDs))
	copy(cp, v.clientIDs)
	return cp
}

// ClientConfig returns the immutable ClientPolicyView for clientID if configured.
func (v PolicyView) ClientConfig(id string) (ClientPolicyView, bool) {
	if !v.valid {
		return ClientPolicyView{}, false
	}
	cv, ok := v.clients[id]
	return cv, ok
}

// SideloadFacts returns a defensive copy of raw configuration facts for a sideload tool.
func (v PolicyView) SideloadFacts(toolName string) (SideloadToolFacts, bool) {
	if !v.valid {
		return SideloadToolFacts{}, false
	}
	f, ok := v.sideloadFacts[toolName]
	if !ok {
		return SideloadToolFacts{}, false
	}
	return f.clone(), true
}

// MCPServerPrefixes returns a sorted defensive copy of effective tool_prefix values
// for all declared sideload.mcp_servers entries (including enabled=false).
func (v PolicyView) MCPServerPrefixes() []string {
	if !v.valid || len(v.mcpServerPrefixes) == 0 {
		return nil
	}
	cp := make([]string, len(v.mcpServerPrefixes))
	copy(cp, v.mcpServerPrefixes)
	return cp
}

func buildPolicyView(cfg *Config, fingerprint [32]byte, cat *toolmeta.Catalog, enabled toolmeta.EnabledSet, wsRoot string, facts map[string]SideloadToolFacts) PolicyView {
	authMode := strings.ToLower(strings.TrimSpace(cfg.Auth.Mode))
	if authMode == "" {
		authMode = "oauth"
	}
	provider := strings.ToLower(strings.TrimSpace(cfg.Auth.OAuth.Provider))
	if provider == "" {
		provider = "builtin"
	}

	clientIDs := make([]string, 0, len(cfg.Auth.OAuth.Builtin.Clients))
	clients := make(map[string]ClientPolicyView, len(cfg.Auth.OAuth.Builtin.Clients))
	for rawID, c := range cfg.Auth.OAuth.Builtin.Clients {
		id := strings.TrimSpace(rawID)
		clientIDs = append(clientIDs, id)
		var denied []string
		if len(c.DeniedTools) > 0 {
			denied = make([]string, len(c.DeniedTools))
			copy(denied, c.DeniedTools)
		}
		clients[id] = ClientPolicyView{
			role:                  c.Role,
			allowedTools:          c.AllowedTools.Clone(),
			sideloadAllowedTools:  c.SideloadAllowedTools.Clone(),
			deniedTools:           denied,
			allowedProjects:       c.AllowedProjects.Clone(),
			allowSharedSpaceWrite: c.AllowSharedSpaceWrite,
			allowSubagentReview:   c.AllowSubagentReview,
			allowSubagentDispatch: c.AllowSubagentDispatch,
			maxBGWaitTimeout:      c.MaxBGWaitTimeout.Duration,
		}
	}
	sort.Strings(clientIDs)

	factsCopy := make(map[string]SideloadToolFacts, len(facts))
	for k, f := range facts {
		factsCopy[k] = f.clone()
	}

	var mcpPrefixes []string
	if len(cfg.Sideload.MCPServers) > 0 {
		seen := make(map[string]struct{}, len(cfg.Sideload.MCPServers))
		for _, s := range cfg.Sideload.MCPServers {
			p := strings.TrimSpace(s.ToolPrefix)
			if p == "" {
				p = strings.TrimSpace(s.Name)
			}
			if p == "" {
				continue
			}
			if _, dup := seen[p]; !dup {
				seen[p] = struct{}{}
				mcpPrefixes = append(mcpPrefixes, p)
			}
		}
		sort.Strings(mcpPrefixes)
	}

	return PolicyView{
		valid:                    true,
		planFingerprint:          fingerprint,
		catalog:                  cat,
		configuredEnabled:        enabled,
		authMode:                 authMode,
		oauthProvider:            provider,
		localDevBypass:           cfg.Auth.LocalDevBypass,
		workspaceRoot:            wsRoot,
		workspaceAllowedProjects: cfg.Workspace.AllowedProjects.Clone(),
		clientIDs:                clientIDs,
		clients:                  clients,
		sideloadFacts:            factsCopy,
		mcpServerPrefixes:        mcpPrefixes,
	}
}
