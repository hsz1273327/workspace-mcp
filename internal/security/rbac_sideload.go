package security

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

// DynamicSideloadTool records runtime-discovered metadata for a proxied MCP->Tool
// or a single canonical action (<prefix>_<action>) under an action-mode aggregate tool.
type DynamicSideloadTool struct {
	Name     string
	ReadOnly bool
}

// DynamicSideloadAggregate records an action-mode aggregate tool (<prefix>) and
// its server-scoped canonical RBAC action keys (<prefix>_<action>).
type DynamicSideloadAggregate struct {
	ExposedName string
	Actions     []DynamicSideloadTool
}

type dynamicSideloadState struct {
	exposedDirect    map[string]DynamicSideloadTool
	exposedAggregate map[string][]string
	canonicalActions map[string]DynamicSideloadTool
}

func cloneDynamicSideloadState(cur *dynamicSideloadState) dynamicSideloadState {
	next := dynamicSideloadState{
		exposedDirect:    make(map[string]DynamicSideloadTool),
		exposedAggregate: make(map[string][]string),
		canonicalActions: make(map[string]DynamicSideloadTool),
	}
	if cur == nil {
		return next
	}
	for k, v := range cur.exposedDirect {
		next.exposedDirect[k] = v
	}
	for k, v := range cur.exposedAggregate {
		cp := make([]string, len(v))
		copy(cp, v)
		next.exposedAggregate[k] = cp
	}
	for k, v := range cur.canonicalActions {
		next.canonicalActions[k] = v
	}
	return next
}

// RegisterDynamicSideloadTools atomically registers startup-discovered direct-mode
// MCP->Tools after verifying none collide with the static catalog or duplicate each other.
func (a *ClientAuthorizer) RegisterDynamicSideloadTools(tools []DynamicSideloadTool) error {
	return a.RegisterDynamicSideloadRegistry(tools, nil)
}

// RegisterDynamicSideloadRegistry atomically registers startup-discovered direct-mode
// tools and action-mode aggregate tools, enforcing dual-namespace uniqueness and the
// instance-wide single-write-client invariant in TrustMultiClient.
func (a *ClientAuthorizer) RegisterDynamicSideloadRegistry(direct []DynamicSideloadTool, aggregates []DynamicSideloadAggregate) error {
	if !a.isReady() {
		return errors.New("security: authorizer is not initialized")
	}
	a.dynMu.Lock()
	defer a.dynMu.Unlock()

	next := cloneDynamicSideloadState(a.dynamicSideloads.Load())
	for _, dt := range direct {
		name := strings.TrimSpace(dt.Name)
		if err := toolmeta.ValidateToolName(name); err != nil {
			return fmt.Errorf("security: invalid dynamic sideload tool name %q: %w", dt.Name, err)
		}
		if a.catalog.Contains(name) {
			return fmt.Errorf("security: dynamic sideload tool %q collides with static catalog", name)
		}
		if _, dup := next.exposedDirect[name]; dup {
			return fmt.Errorf("security: duplicate dynamic sideload tool %q", name)
		}
		if _, dup := next.exposedAggregate[name]; dup {
			return fmt.Errorf("security: dynamic sideload tool %q collides with aggregate tool", name)
		}
		if _, dup := next.canonicalActions[name]; dup {
			return fmt.Errorf("security: duplicate canonical dynamic sideload key %q", name)
		}
		entry := DynamicSideloadTool{Name: name, ReadOnly: dt.ReadOnly}
		next.exposedDirect[name] = entry
		next.canonicalActions[name] = entry
	}

	for _, agg := range aggregates {
		aggName := strings.TrimSpace(agg.ExposedName)
		if err := toolmeta.ValidateToolName(aggName); err != nil {
			return fmt.Errorf("security: invalid aggregate sideload tool name %q: %w", agg.ExposedName, err)
		}
		if a.catalog.Contains(aggName) {
			return fmt.Errorf("security: aggregate sideload tool %q collides with static catalog", aggName)
		}
		if _, dup := next.exposedDirect[aggName]; dup {
			return fmt.Errorf("security: aggregate sideload tool %q collides with direct sideload tool", aggName)
		}
		if _, dup := next.exposedAggregate[aggName]; dup {
			return fmt.Errorf("security: duplicate aggregate sideload tool %q", aggName)
		}
		if len(agg.Actions) == 0 {
			return fmt.Errorf("security: aggregate sideload tool %q must declare at least one action", aggName)
		}
		owned := make([]string, 0, len(agg.Actions))
		for _, act := range agg.Actions {
			actName := strings.TrimSpace(act.Name)
			if err := toolmeta.ValidateToolName(actName); err != nil {
				return fmt.Errorf("security: invalid canonical sideload action key %q: %w", act.Name, err)
			}
			if a.catalog.Contains(actName) {
				return fmt.Errorf("security: canonical sideload action key %q collides with static catalog", actName)
			}
			if _, dup := next.canonicalActions[actName]; dup {
				return fmt.Errorf("security: duplicate canonical dynamic sideload key %q", actName)
			}
			next.canonicalActions[actName] = DynamicSideloadTool{Name: actName, ReadOnly: act.ReadOnly}
			owned = append(owned, actName)
		}
		next.exposedAggregate[aggName] = owned
	}

	if a.trustMode == TrustMultiClient {
		var writers []string
		for clientID, pol := range a.policies {
			isWriter := pol.hasEffectiveWriteCapability
			if !isWriter && pol.role != RoleReviewer {
				for toolName, dt := range next.canonicalActions {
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

func (a *ClientAuthorizer) authorizeCanonicalDynamicAction(ctx context.Context, dt DynamicSideloadTool) bool {
	if a.trustMode == TrustDeploymentWide {
		return true
	}
	_, pol, ok := a.lookupClient(ctx)
	if !ok || !pol.effectiveTools[dt.Name] {
		return false
	}
	if !dt.ReadOnly && pol.role == RoleReviewer {
		return false
	}
	return true
}

func (a *ClientAuthorizer) authorizeDynamicExposedTool(ctx context.Context, toolName string) bool {
	st := a.dynamicSideloads.Load()
	if st == nil {
		return false
	}
	if dt, ok := st.exposedDirect[toolName]; ok {
		return a.authorizeCanonicalDynamicAction(ctx, dt)
	}
	if ownedKeys, ok := st.exposedAggregate[toolName]; ok {
		for _, key := range ownedKeys {
			if dt, exists := st.canonicalActions[key]; exists && a.authorizeCanonicalDynamicAction(ctx, dt) {
				return true
			}
		}
		return false
	}
	return false
}

// AuthorizeSideloadAction reports whether the caller in ctx is permitted to access
// the canonical dynamic sideload action key (<prefix>_<action>).
func (a *ClientAuthorizer) AuthorizeSideloadAction(ctx context.Context, canonicalKey string) bool {
	if !a.isReady() {
		return false
	}
	st := a.dynamicSideloads.Load()
	if st == nil {
		return false
	}
	dt, ok := st.canonicalActions[strings.TrimSpace(canonicalKey)]
	if !ok {
		return false
	}
	return a.authorizeCanonicalDynamicAction(ctx, dt)
}

// AuthorizeSideloadWrite reports whether the caller in ctx can invoke the given write-capable sideload tool or canonical action.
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
	st := a.dynamicSideloads.Load()
	if st == nil {
		return false
	}
	dt, ok := st.canonicalActions[t]
	if !ok || dt.ReadOnly {
		return false
	}
	return a.authorizeCanonicalDynamicAction(ctx, dt)
}
