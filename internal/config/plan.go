package config

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

// RuntimePlan is the immutable, Stage-A-validated configuration snapshot produced by
// Load, LoadBytes, or Resolve. Section accessors return mutation-isolated deep copies
// intended to be extracted once during server startup wiring (never on hot paths).
type RuntimePlan struct {
	cfg               *Config
	fingerprint       [32]byte
	secretEnvNames    []string
	catalog           *toolmeta.Catalog
	featureFlags      toolmeta.FeatureFlags
	configuredEnabled toolmeta.EnabledSet
	policyView        PolicyView
}

// Resolve runs Stage A validation on cfg with zero process environment I/O and zero
// implicit clamping, then seals an immutable RuntimePlan.
func Resolve(cfg *Config) (*RuntimePlan, error) {
	if cfg == nil {
		return nil, errors.New("config cannot be nil")
	}
	cloned, err := deepCloneConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("clone config: %w", err)
	}

	cat, flags, enabled, facts, err := validateStageA(cloned)
	if err != nil {
		return nil, err
	}

	canonicalBytes, err := json.Marshal(cloned)
	if err != nil {
		return nil, fmt.Errorf("fingerprint config: %w", err)
	}
	fingerprint := sha256.Sum256(canonicalBytes)

	wsRoot := strings.TrimSpace(cloned.Workspace.Root)
	if wsRoot != "" {
		if abs, absErr := filepath.Abs(wsRoot); absErr == nil {
			wsRoot = evalSymlinksBestEffort(abs)
		}
	}

	secrets := cloned.SecretEnvNames()
	pv := buildPolicyView(cloned, fingerprint, cat, enabled, wsRoot, facts)

	return &RuntimePlan{
		cfg:               cloned,
		fingerprint:       fingerprint,
		secretEnvNames:    secrets,
		catalog:           cat,
		featureFlags:      flags,
		configuredEnabled: enabled,
		policyView:        pv,
	}, nil
}

// Fingerprint returns the deterministic SHA-256 hash of the sealed configuration.
func (p *RuntimePlan) Fingerprint() [32]byte {
	if p == nil {
		return [32]byte{}
	}
	return p.fingerprint
}

// SecretEnvNames returns a defensive copy of all configured secret env var names.
func (p *RuntimePlan) SecretEnvNames() []string {
	if p == nil || len(p.secretEnvNames) == 0 {
		return nil
	}
	cp := make([]string, len(p.secretEnvNames))
	copy(cp, p.secretEnvNames)
	return cp
}

// Catalog returns the immutable global tool catalog.
func (p *RuntimePlan) Catalog() *toolmeta.Catalog {
	if p == nil {
		return nil
	}
	return p.catalog
}

// FeatureFlags returns the deployment-level feature switches derived from config.
func (p *RuntimePlan) FeatureFlags() toolmeta.FeatureFlags {
	if p == nil {
		return toolmeta.FeatureFlags{}
	}
	return p.featureFlags
}

// ConfiguredEnabled returns the deployment-level enabled tool set.
func (p *RuntimePlan) ConfiguredEnabled() toolmeta.EnabledSet {
	if p == nil {
		return toolmeta.EnabledSet{}
	}
	return p.configuredEnabled
}

// PolicyView returns the immutable raw-fact projection for Stage B RBAC compilation.
func (p *RuntimePlan) PolicyView() PolicyView {
	if p == nil {
		return PolicyView{}
	}
	return p.policyView
}

// Config returns a mutation-isolated deep clone of the sealed Config.
// Why: Startup wiring should extract the sealed snapshot atomically from RuntimePlan
// rather than enumerating fields manually or reading an unverified mutable *Config.
func (p *RuntimePlan) Config() *Config {
	if p == nil || p.cfg == nil {
		return nil
	}
	cloned, err := deepCloneConfig(p.cfg)
	if err != nil {
		return nil
	}
	return cloned
}

// Server returns a mutation-isolated copy of ServerConfig.
func (p *RuntimePlan) Server() ServerConfig {
	var out ServerConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Server, &out)
	}
	return out
}

// Auth returns a mutation-isolated copy of AuthConfig.
func (p *RuntimePlan) Auth() AuthConfig {
	var out AuthConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Auth, &out)
	}
	return out
}

// Workspace returns a mutation-isolated copy of WorkspaceConfig.
// Why: A nil/uninitialized RuntimePlan must fail closed (AllowlistDenyAll) just like every
// other accessor and zero-value PolicyView, never returning an unrestricted allowlist.
func (p *RuntimePlan) Workspace() WorkspaceConfig {
	if p == nil || p.cfg == nil {
		return WorkspaceConfig{}
	}
	out := WorkspaceConfig{AllowedProjects: UnrestrictedAllowlist()}
	mustCloneSection(p.cfg.Workspace, &out)
	out.AllowedProjects = p.cfg.Workspace.AllowedProjects.Clone()
	return out
}

// Preview returns a mutation-isolated copy of PreviewConfig.
func (p *RuntimePlan) Preview() PreviewConfig {
	var out PreviewConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Preview, &out)
	}
	return out
}

// Runtime returns a mutation-isolated copy of RuntimeConfig.
func (p *RuntimePlan) Runtime() RuntimeConfig {
	var out RuntimeConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Runtime, &out)
	}
	return out
}

// Execution returns a mutation-isolated copy of ExecutionConfig.
func (p *RuntimePlan) Execution() ExecutionConfig {
	var out ExecutionConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Execution, &out)
	}
	return out
}

// Credentials returns a mutation-isolated copy of CredentialsConfig.
func (p *RuntimePlan) Credentials() CredentialsConfig {
	var out CredentialsConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Credentials, &out)
	}
	return out
}

// Logging returns a mutation-isolated copy of LoggingConfig.
func (p *RuntimePlan) Logging() LoggingConfig {
	var out LoggingConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Logging, &out)
	}
	return out
}

// Notifications returns a mutation-isolated copy of NotificationsConfig.
func (p *RuntimePlan) Notifications() NotificationsConfig {
	var out NotificationsConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Notifications, &out)
	}
	return out
}

// Sideload returns a mutation-isolated copy of SideloadConfig.
func (p *RuntimePlan) Sideload() SideloadConfig {
	var out SideloadConfig
	if p != nil && p.cfg != nil {
		mustCloneSection(p.cfg.Sideload, &out)
	}
	return out
}

func deepCloneConfig(src *Config) (*Config, error) {
	//Why: Validate StringAllowlist modes explicitly before JSON round-tripping so
	// illegal internal combinations fail fast instead of normalizing silently.
	if err := src.Workspace.AllowedProjects.Validate(); err != nil {
		return nil, fmt.Errorf("workspace.allowed_projects: %w", err)
	}
	for id, cl := range src.Auth.OAuth.Builtin.Clients {
		if err := cl.AllowedTools.Validate(); err != nil {
			return nil, fmt.Errorf("auth.oauth.builtin.clients[%q].allowed_tools: %w", id, err)
		}
		if err := cl.SideloadAllowedTools.Validate(); err != nil {
			return nil, fmt.Errorf("auth.oauth.builtin.clients[%q].sideload_allowed_tools: %w", id, err)
		}
		if err := cl.AllowedProjects.Validate(); err != nil {
			return nil, fmt.Errorf("auth.oauth.builtin.clients[%q].allowed_projects: %w", id, err)
		}
	}

	raw, err := json.Marshal(src)
	if err != nil {
		return nil, err
	}
	dst := &Config{
		Workspace: WorkspaceConfig{AllowedProjects: UnrestrictedAllowlist()},
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return nil, err
	}
	// Preserve exact StringAllowlist modes verbatim across clone.
	dst.Workspace.AllowedProjects = src.Workspace.AllowedProjects.Clone()
	for id, cl := range src.Auth.OAuth.Builtin.Clients {
		if dstCl, ok := dst.Auth.OAuth.Builtin.Clients[id]; ok {
			dstCl.AllowedTools = cl.AllowedTools.Clone()
			dstCl.SideloadAllowedTools = cl.SideloadAllowedTools.Clone()
			dstCl.AllowedProjects = cl.AllowedProjects.Clone()
			dst.Auth.OAuth.Builtin.Clients[id] = dstCl
		}
	}
	return dst, nil
}

func mustCloneSection[T any](src T, dst *T) {
	raw, err := json.Marshal(src)
	if err != nil {
		panic(fmt.Sprintf("config: failed to marshal sealed section: %v", err))
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		panic(fmt.Sprintf("config: failed to unmarshal sealed section: %v", err))
	}
}
