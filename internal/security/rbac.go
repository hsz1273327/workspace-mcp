package security

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

const (
	// RoleReviewer permits read-only repository, inbox, and background-task inspection tools.
	// Multiple reviewer clients may coexist in a single workspace-mcp instance.
	RoleReviewer = "reviewer"
	// RoleDeveloper permits full workspace and control-plane development tools (excluding
	// shared-space write actions unless allow_shared_space_write=true).
	// At most one write-capable client is permitted per workspace-mcp instance.
	RoleDeveloper = "developer"

	ToolSharedAssets     = "shared_assets"
	ToolReviewCode       = "review_code"
	ToolDispatchSubagent = "dispatch_subagent"
	ToolBGTask           = "bg_task"
)

// TrustMode classifies the authorization trust model derived exclusively by Stage B
// from a sealed config.PolicyView. Zero value is TrustModeUnknown (Fail-Closed).
type TrustMode uint8

const (
	TrustModeUnknown    TrustMode = 0
	TrustMultiClient    TrustMode = 1
	TrustDeploymentWide TrustMode = 2
)

// String returns the canonical string representation of m.
func (m TrustMode) String() string {
	switch m {
	case TrustMultiClient:
		return "multi_client"
	case TrustDeploymentWide:
		return "deployment_wide"
	default:
		return "unknown"
	}
}

// DynamicSideloadTool records runtime-discovered metadata for a proxied MCP->Tool.
type DynamicSideloadTool struct {
	Name     string
	ReadOnly bool
}

type compiledClientPolicy struct {
	role                         string
	effectiveTools               map[string]bool
	allowedProjects              config.StringAllowlist
	maxBGWaitTimeout             time.Duration
	hasBuiltinWrite              bool
	hasSideloadWrite             bool
	hasEffectiveSharedSpaceWrite bool
	hasEffectiveWriteCapability  bool
}

// ClientAuthorizer is the Stage-B-validated, ctx-bound, Fail-Closed RBAC authorizer.
// Zero value or nil *ClientAuthorizer denies every authorization check.
type ClientAuthorizer struct {
	initialized              bool
	planFingerprint          [32]byte
	trustMode                TrustMode
	catalog                  *toolmeta.Catalog
	configuredEnabled        toolmeta.EnabledSet
	workspaceRoot            string
	workspaceAllowedProjects config.StringAllowlist
	policies                 map[string]compiledClientPolicy
	dynMu                    sync.Mutex
	dynamicSideloads         atomic.Pointer[map[string]DynamicSideloadTool]
}

// NewAuthorizerFromPlan validates Stage B RBAC semantics from a sealed RuntimePlan.
func NewAuthorizerFromPlan(plan *config.RuntimePlan) (*ClientAuthorizer, error) {
	if plan == nil {
		return nil, errors.New("security: runtime plan cannot be nil")
	}
	return NewAuthorizerFromPolicyView(plan.PolicyView())
}

// NewAuthorizerFromPolicyView is the sole Stage B RBAC compiler and validator.
// It rejects zero/invalid PolicyView{}, validates domain-split tool lists and roles,
// derives TrustMode, and enforces the single-write-client invariant in TrustMultiClient.
func NewAuthorizerFromPolicyView(view config.PolicyView) (*ClientAuthorizer, error) {
	if !view.IsValid() || view.Catalog() == nil {
		return nil, errors.New("security: invalid or uninitialized PolicyView")
	}

	trustMode, err := deriveTrustMode(view)
	if err != nil {
		return nil, err
	}

	wsAllowed, err := normalizeAllowlistProjects(view.WorkspaceAllowedProjects(), "workspace.allowed_projects")
	if err != nil {
		return nil, err
	}

	authz := &ClientAuthorizer{
		initialized:              true,
		planFingerprint:          view.PlanFingerprint(),
		trustMode:                trustMode,
		catalog:                  view.Catalog(),
		configuredEnabled:        view.ConfiguredEnabled(),
		workspaceRoot:            view.WorkspaceRoot(),
		workspaceAllowedProjects: wsAllowed,
		policies:                 make(map[string]compiledClientPolicy),
	}

	if trustMode == TrustMultiClient {
		var writers []string
		for _, clientID := range view.ClientIDs() {
			cv, ok := view.ClientConfig(clientID)
			if !ok {
				return nil, fmt.Errorf("security: missing policy view for client %q", clientID)
			}
			compiled, err := compileClientPolicy(clientID, cv, view)
			if err != nil {
				return nil, err
			}
			authz.policies[clientID] = compiled
			if compiled.hasEffectiveWriteCapability {
				writers = append(writers, clientID)
			}
		}
		if len(writers) > 1 {
			sort.Strings(writers)
			return nil, fmt.Errorf("auth.oauth.builtin.clients permits at most one write-capable client per workspace-mcp instance (found %d: %s); assign role \"reviewer\" or read-only allowed_tools to additional clients", len(writers), strings.Join(writers, ", "))
		}
	}

	return authz, nil
}

func deriveTrustMode(view config.PolicyView) (TrustMode, error) {
	authMode := strings.ToLower(strings.TrimSpace(view.AuthMode()))
	if authMode == "" {
		authMode = "oauth"
	}
	switch authMode {
	case "oauth", "cloudflare_access", "both":
	default:
		return TrustModeUnknown, fmt.Errorf("security: unrecognized auth.mode %q", view.AuthMode())
	}

	provider := strings.ToLower(strings.TrimSpace(view.OAuthProvider()))
	if provider == "" {
		provider = "builtin"
	}
	if authMode == "oauth" || authMode == "both" {
		switch provider {
		case "builtin", "external":
		default:
			return TrustModeUnknown, fmt.Errorf("security: unrecognized auth.oauth.provider %q", view.OAuthProvider())
		}
	}

	clientCount := len(view.ClientIDs())
	if view.LocalDevBypass() {
		if clientCount > 0 {
			return TrustModeUnknown, errors.New("security: auth.local_dev_bypass=true cannot be combined with auth.oauth.builtin.clients")
		}
		return TrustDeploymentWide, nil
	}

	if clientCount > 0 {
		if authMode != "oauth" || provider != "builtin" {
			return TrustModeUnknown, fmt.Errorf("security: auth.oauth.builtin.clients requires auth.mode=oauth and auth.oauth.provider=builtin (got mode=%q provider=%q)", authMode, provider)
		}
		return TrustMultiClient, nil
	}
	return TrustDeploymentWide, nil
}

func normalizeAllowlistProjects(raw config.StringAllowlist, field string) (config.StringAllowlist, error) {
	if err := raw.Validate(); err != nil {
		return config.DenyAllAllowlist(), fmt.Errorf("%s: %w", field, err)
	}
	if !raw.IsExplicit() {
		return raw.Clone(), nil
	}
	items := raw.Items()
	out := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, entry := range items {
		norm, err := NormalizeAllowedProjectEntry(entry)
		if err != nil {
			return config.DenyAllAllowlist(), fmt.Errorf("invalid %s entry %q: %w", field, entry, err)
		}
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	if len(out) == 0 {
		return config.DenyAllAllowlist(), nil
	}
	return config.AllowlistFromSlice(out), nil
}

func compileClientPolicy(clientID string, cv config.ClientPolicyView, view config.PolicyView) (compiledClientPolicy, error) {
	prefix := fmt.Sprintf("auth.oauth.builtin.clients[%q]", clientID)
	cat := view.Catalog()
	enabled := view.ConfiguredEnabled()

	role := strings.ToLower(strings.TrimSpace(cv.Role()))
	switch role {
	case "", RoleReviewer, RoleDeveloper:
	default:
		return compiledClientPolicy{}, fmt.Errorf("invalid %s.role %q (must be reviewer or developer)", prefix, cv.Role())
	}

	if role == RoleReviewer && cv.AllowSharedSpaceWrite() {
		return compiledClientPolicy{}, fmt.Errorf("%s cannot set allow_shared_space_write=true with role \"reviewer\"", prefix)
	}
	if role == RoleReviewer && cv.AllowSubagentDispatch() {
		return compiledClientPolicy{}, fmt.Errorf("%s cannot set allow_subagent_dispatch=true with role \"reviewer\"", prefix)
	}

	allowedBuiltins := cv.AllowedTools()
	if err := allowedBuiltins.Validate(); err != nil {
		return compiledClientPolicy{}, fmt.Errorf("%s.allowed_tools: %w", prefix, err)
	}
	//Why: Both explicit [] (AllowlistDenyAll) and non-empty [...] conflict with role;
	// only an omitted allowed_tools (AllowlistUnrestricted) defers to role defaults.
	if role != "" && !allowedBuiltins.IsUnrestricted() {
		return compiledClientPolicy{}, fmt.Errorf("%s cannot set both role (%q) and allowed_tools; use role with optional denied_tools, or allowed_tools alone", prefix, role)
	}

	allowedSideloads := cv.SideloadAllowedTools()
	if err := allowedSideloads.Validate(); err != nil {
		return compiledClientPolicy{}, fmt.Errorf("%s.sideload_allowed_tools: %w", prefix, err)
	}

	mcpPrefixes := view.MCPServerPrefixes()
	denied := make(map[string]bool)
	for _, rawTool := range cv.DeniedTools() {
		t := strings.TrimSpace(rawTool)
		if t == "" {
			continue
		}
		if !cat.Contains(t) && !matchesMCPServerPrefix(t, mcpPrefixes) {
			return compiledClientPolicy{}, fmt.Errorf("unknown %s.denied_tools entry %q", prefix, rawTool)
		}
		denied[t] = true
	}

	effective := make(map[string]bool)
	var explicitRequiresBG []string

	// 1. Built-in domain resolution.
	if !allowedBuiltins.IsUnrestricted() {
		for _, rawTool := range allowedBuiltins.Items() {
			t := strings.TrimSpace(rawTool)
			if t == "" {
				continue
			}
			spec, ok := cat.Lookup(t)
			if !ok {
				return compiledClientPolicy{}, fmt.Errorf("unknown %s.allowed_tools entry %q", prefix, rawTool)
			}
			if spec.Domain != toolmeta.DomainBuiltin {
				return compiledClientPolicy{}, fmt.Errorf("%s.allowed_tools entry %q belongs to the sideload domain; configure it under sideload_allowed_tools instead", prefix, t)
			}
			if t == ToolReviewCode && !cv.AllowSubagentReview() {
				return compiledClientPolicy{}, fmt.Errorf("%s.allowed_tools entry %q requires allow_subagent_review=true", prefix, t)
			}
			if t == ToolDispatchSubagent && !cv.AllowSubagentDispatch() {
				return compiledClientPolicy{}, fmt.Errorf("%s.allowed_tools entry %q requires allow_subagent_dispatch=true", prefix, t)
			}
			if !denied[t] {
				effective[t] = true
				if spec.RequiresBGTask {
					explicitRequiresBG = append(explicitRequiresBG, t)
				}
			}
		}
	} else {
		for _, spec := range cat.ByDomain(toolmeta.DomainBuiltin) {
			if role == RoleReviewer && spec.Access == toolmeta.AccessWrite {
				continue
			}
			if spec.Name == ToolReviewCode && !cv.AllowSubagentReview() {
				continue
			}
			if spec.Name == ToolDispatchSubagent && !cv.AllowSubagentDispatch() {
				continue
			}
			if !denied[spec.Name] {
				effective[spec.Name] = true
			}
		}
	}

	// 2. Sideload domain resolution.
	if !allowedSideloads.IsUnrestricted() {
		for _, rawTool := range allowedSideloads.Items() {
			t := strings.TrimSpace(rawTool)
			if t == "" {
				continue
			}
			spec, ok := cat.Lookup(t)
			if !ok {
				//Why: Dynamic MCP->Tools (<prefix>_<tool>) are discovered at server startup after
				// Stage B runs; accept valid prefix-matched names here and enforce ReadOnly/write
				// gating fail-closed once discovered tools are registered.
				if matchesMCPServerPrefix(t, mcpPrefixes) {
					if !denied[t] {
						effective[t] = true
					}
					continue
				}
				return compiledClientPolicy{}, fmt.Errorf("unknown %s.sideload_allowed_tools entry %q", prefix, rawTool)
			}
			if spec.Domain != toolmeta.DomainSideload {
				return compiledClientPolicy{}, fmt.Errorf("%s.sideload_allowed_tools entry %q belongs to the built-in domain; configure it under allowed_tools instead", prefix, t)
			}
			if role == RoleReviewer && spec.Access != toolmeta.AccessReadOnly {
				return compiledClientPolicy{}, fmt.Errorf("%s with role \"reviewer\" cannot allow non-read-only sideload tool %q", prefix, t)
			}
			if !denied[t] {
				effective[t] = true
				if spec.RequiresBGTask {
					explicitRequiresBG = append(explicitRequiresBG, t)
				}
			}
		}
	} else if role == RoleDeveloper || (role == "" && allowedBuiltins.IsUnrestricted()) {
		//Why: Implicit sideload inheritance is strictly scoped to unauthenticated, public HTTPS
		// GET/HEAD read-only custom API tools for developer/unrestricted clients so private
		// network or secret-bearing tools can never be exposed without explicit opt-in.
		for _, spec := range cat.ByDomain(toolmeta.DomainSideload) {
			if denied[spec.Name] || spec.Access != toolmeta.AccessReadOnly {
				continue
			}
			facts, ok := view.SideloadFacts(spec.Name)
			if !ok || !isImplicitlyInheritableCustomAPI(facts) {
				continue
			}
			effective[spec.Name] = true
		}
	}

	// 3. Verify explicit RequiresBGTask tools have effective bg_task permission.
	if len(explicitRequiresBG) > 0 && !effective[ToolBGTask] {
		sort.Strings(explicitRequiresBG)
		return compiledClientPolicy{}, fmt.Errorf("%s explicitly allows background-task tool(s) %s without effective %q permission", prefix, strings.Join(explicitRequiresBG, ", "), ToolBGTask)
	}

	// 4. Normalize per-client allowed_projects.
	projects, err := normalizeAllowlistProjects(cv.AllowedProjects(), prefix+".allowed_projects")
	if err != nil {
		return compiledClientPolicy{}, err
	}

	// 5. Derive effective write capabilities (intersected with deployment ConfiguredEnabled).
	//Why: AccessMixed-only clients (e.g. git_workflow/forge_workflow/bg_task without any
	// AccessWrite built-in tool) must NOT receive hasBuiltinWrite=true, preventing reviewers
	// or narrow read-only clients from invoking mutating actions on mixed tools.
	hasBuiltinWrite := false
	hasSideloadWrite := false
	for toolName := range effective {
		if !enabled.Contains(toolName) {
			continue
		}
		spec, ok := cat.Lookup(toolName)
		if !ok || spec.Access != toolmeta.AccessWrite {
			continue
		}
		switch spec.Domain {
		case toolmeta.DomainBuiltin:
			hasBuiltinWrite = true
		case toolmeta.DomainSideload:
			hasSideloadWrite = true
		}
	}
	hasSharedWrite := cv.AllowSharedSpaceWrite() && enabled.Contains(ToolSharedAssets) && effective[ToolSharedAssets]

	return compiledClientPolicy{
		role:                         role,
		effectiveTools:               effective,
		allowedProjects:              projects,
		maxBGWaitTimeout:             cv.MaxBGWaitTimeout(),
		hasBuiltinWrite:              hasBuiltinWrite,
		hasSideloadWrite:             hasSideloadWrite,
		hasEffectiveSharedSpaceWrite: hasSharedWrite,
		hasEffectiveWriteCapability:  hasBuiltinWrite || hasSideloadWrite || hasSharedWrite,
	}, nil
}

func isImplicitlyInheritableCustomAPI(f config.SideloadToolFacts) bool {
	if !f.IsCustomAPI || f.HasSecretHeaders || f.AllowPrivateDNS || len(f.Methods) == 0 {
		return false
	}
	if !netguard.IsPublicHTTPSBaseURL(f.BaseURL) {
		return false
	}
	for _, m := range f.Methods {
		upper := strings.ToUpper(strings.TrimSpace(m))
		if upper != "GET" && upper != "HEAD" {
			return false
		}
	}
	return true
}

func (a *ClientAuthorizer) isReady() bool {
	return a != nil && a.initialized && a.trustMode != TrustModeUnknown && a.catalog != nil
}

func (a *ClientAuthorizer) lookupClient(ctx context.Context) (string, compiledClientPolicy, bool) {
	if !a.isReady() || a.trustMode != TrustMultiClient {
		return "", compiledClientPolicy{}, false
	}
	clientID := strings.TrimSpace(OAuthClientIDFromContext(ctx))
	if clientID == "" {
		return "", compiledClientPolicy{}, false
	}
	pol, ok := a.policies[clientID]
	return clientID, pol, ok
}

// PlanFingerprint returns the SHA-256 fingerprint of the sealed RuntimePlan.
func (a *ClientAuthorizer) PlanFingerprint() [32]byte {
	if !a.isReady() {
		return [32]byte{}
	}
	return a.planFingerprint
}

// TrustMode returns the derived TrustMode (TrustModeUnknown on nil/uninitialized authorizer).
func (a *ClientAuthorizer) TrustMode() TrustMode {
	if !a.isReady() {
		return TrustModeUnknown
	}
	return a.trustMode
}

func matchesMCPServerPrefix(toolName string, prefixes []string) bool {
	if len(prefixes) == 0 || toolmeta.ValidateToolName(toolName) != nil {
		return false
	}
	for _, p := range prefixes {
		if strings.HasPrefix(toolName, p+"_") {
			return true
		}
	}
	return false
}

// IsStaticToolName reports whether toolName is registered in the static Stage A catalog
// (built-in tools, fixed sideload specs, and declared custom_api_tools).
func (a *ClientAuthorizer) IsStaticToolName(toolName string) bool {
	if !a.isReady() {
		return false
	}
	return a.catalog.Contains(strings.TrimSpace(toolName))
}

// RegisterDynamicSideloadTools atomically registers startup-discovered MCP->Tools
// after verifying none collide with the static catalog or duplicate each other.
func (a *ClientAuthorizer) RegisterDynamicSideloadTools(tools []DynamicSideloadTool) error {
	if !a.isReady() {
		return errors.New("security: authorizer is not initialized")
	}
	a.dynMu.Lock()
	defer a.dynMu.Unlock()

	next := make(map[string]DynamicSideloadTool, len(tools))
	if cur := a.dynamicSideloads.Load(); cur != nil {
		for k, v := range *cur {
			next[k] = v
		}
	}
	for _, dt := range tools {
		name := strings.TrimSpace(dt.Name)
		if err := toolmeta.ValidateToolName(name); err != nil {
			return fmt.Errorf("security: invalid dynamic sideload tool name %q: %w", dt.Name, err)
		}
		if a.catalog.Contains(name) {
			return fmt.Errorf("security: dynamic sideload tool %q collides with static catalog", name)
		}
		if _, dup := next[name]; dup {
			return fmt.Errorf("security: duplicate dynamic sideload tool %q", name)
		}
		next[name] = DynamicSideloadTool{Name: name, ReadOnly: dt.ReadOnly}
	}

	//Why: Re-check the single-writer-client invariant once dynamic MCP->Tools read/write
	// classification is known so two non-reviewer clients cannot both gain write capability.
	if a.trustMode == TrustMultiClient {
		var writers []string
		for clientID, pol := range a.policies {
			isWriter := pol.hasEffectiveWriteCapability
			if !isWriter && pol.role != RoleReviewer {
				for toolName, dt := range next {
					if !dt.ReadOnly && pol.effectiveTools[toolName] {
						isWriter = true
						break
					}
				}
			}
			if isWriter {
				writers = append(writers, clientID)
			}
		}
		if len(writers) > 1 {
			sort.Strings(writers)
			return fmt.Errorf("auth.oauth.builtin.clients permits at most one write-capable client per workspace-mcp instance (found %d with dynamic MCP->Tools: %s); assign role \"reviewer\" or remove write tools from additional clients", len(writers), strings.Join(writers, ", "))
		}
	}

	a.dynamicSideloads.Store(&next)
	return nil
}

func (a *ClientAuthorizer) lookupDynamicSideload(toolName string) (DynamicSideloadTool, bool) {
	if a == nil {
		return DynamicSideloadTool{}, false
	}
	cur := a.dynamicSideloads.Load()
	if cur == nil {
		return DynamicSideloadTool{}, false
	}
	dt, ok := (*cur)[toolName]
	return dt, ok
}

// AuthorizeTool reports whether the caller in ctx is permitted to invoke toolName.
func (a *ClientAuthorizer) AuthorizeTool(ctx context.Context, toolName string) bool {
	if !a.isReady() {
		return false
	}
	t := strings.TrimSpace(toolName)
	if t == "" {
		return false
	}
	if a.configuredEnabled.Contains(t) {
		if a.trustMode == TrustDeploymentWide {
			return true
		}
		_, pol, ok := a.lookupClient(ctx)
		if !ok {
			return false
		}
		return pol.effectiveTools[t]
	}
	dyn, ok := a.lookupDynamicSideload(t)
	if !ok {
		return false
	}
	if a.trustMode == TrustDeploymentWide {
		return true
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok || !pol.effectiveTools[t] {
		return false
	}
	//Why: Dynamic MCP->Tools read/write classification is only known at startup discovery;
	// fail closed if a reviewer client was configured with a tool that turned out to be write-capable.
	if !dyn.ReadOnly && pol.role == RoleReviewer {
		return false
	}
	return true
}

// AuthorizeProject reports whether the caller in ctx is permitted to access projectID.
func (a *ClientAuthorizer) AuthorizeProject(ctx context.Context, projectID string) bool {
	if !a.isReady() {
		return false
	}
	if !MatchAllowedProject(projectID, a.workspaceAllowedProjects) {
		return false
	}
	if a.trustMode == TrustDeploymentWide {
		return true
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok {
		return false
	}
	return MatchAllowedProject(projectID, pol.allowedProjects)
}

// HasProjectRestriction reports whether the caller in ctx has any project allowlist restriction.
// Returns true (Fail-Closed) on nil/uninitialized authorizer or unknown client.
func (a *ClientAuthorizer) HasProjectRestriction(ctx context.Context) bool {
	if !a.isReady() {
		return true
	}
	if !a.workspaceAllowedProjects.IsUnrestricted() {
		return true
	}
	if a.trustMode == TrustDeploymentWide {
		return false
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok {
		return true
	}
	return !pol.allowedProjects.IsUnrestricted()
}

// MaxBGWaitTimeout returns the per-client bg_task wait timeout cap (0 if unset or fail-closed).
func (a *ClientAuthorizer) MaxBGWaitTimeout(ctx context.Context) time.Duration {
	if !a.isReady() || a.trustMode != TrustMultiClient {
		return 0
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok {
		return 0
	}
	return pol.maxBGWaitTimeout
}

// AuthorizeSharedSpaceWrite reports whether the caller in ctx can write to shared_assets outbox.
func (a *ClientAuthorizer) AuthorizeSharedSpaceWrite(ctx context.Context) bool {
	if !a.isReady() {
		return false
	}
	if a.trustMode == TrustDeploymentWide {
		return a.configuredEnabled.Contains(ToolSharedAssets)
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok {
		return false
	}
	return pol.hasEffectiveSharedSpaceWrite
}

// AuthorizeBuiltinWrite reports whether the caller in ctx holds built-in write capability.
func (a *ClientAuthorizer) AuthorizeBuiltinWrite(ctx context.Context) bool {
	if !a.isReady() {
		return false
	}
	if a.trustMode == TrustDeploymentWide {
		return true
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok {
		return false
	}
	return pol.hasBuiltinWrite
}

// AuthorizeSideloadWrite reports whether the caller in ctx can invoke the given write-capable sideload tool.
func (a *ClientAuthorizer) AuthorizeSideloadWrite(ctx context.Context, toolName string) bool {
	if !a.isReady() {
		return false
	}
	t := strings.TrimSpace(toolName)
	if spec, ok := a.catalog.Lookup(t); ok {
		if spec.Domain != toolmeta.DomainSideload || spec.Access != toolmeta.AccessWrite {
			return false
		}
		return a.AuthorizeTool(ctx, t)
	}
	dyn, ok := a.lookupDynamicSideload(t)
	if !ok || dyn.ReadOnly {
		return false
	}
	return a.AuthorizeTool(ctx, t)
}
