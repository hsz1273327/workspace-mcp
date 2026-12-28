package toolmeta

import (
	"fmt"
	"sort"
	"strings"
)

// Domain classifies which authorization domain owns a tool.
type Domain uint8

const (
	DomainUnknown  Domain = 0
	DomainBuiltin  Domain = 1
	DomainSideload Domain = 2
)

// String returns the canonical string representation of d.
func (d Domain) String() string {
	switch d {
	case DomainBuiltin:
		return "builtin"
	case DomainSideload:
		return "sideload"
	default:
		return "unknown"
	}
}

// AccessClass classifies the mutation capability of a tool.
// Zero value is AccessClassUnknown so uninitialized specs fail closed in BuildCatalog.
type AccessClass uint8

const (
	AccessClassUnknown AccessClass = 0
	AccessReadOnly     AccessClass = 1
	AccessMixed        AccessClass = 2
	AccessWrite        AccessClass = 3
)

// String returns the canonical string representation of c.
func (c AccessClass) String() string {
	switch c {
	case AccessReadOnly:
		return "read_only"
	case AccessMixed:
		return "mixed"
	case AccessWrite:
		return "write"
	default:
		return "unknown"
	}
}

// ReadOnlyHint reports whether the MCP ReadOnlyHint annotation should be true.
// Only strictly read-only tools advertise ReadOnlyHint=true.
func (c AccessClass) ReadOnlyHint() bool {
	return c == AccessReadOnly
}

// FeatureGate identifies the deployment-level toggle controlling whether a built-in
// or fixed sideload tool is registered on the server.
// GateCustomAPI is resolved from per-tool config rather than BuiltinEnabled.
type FeatureGate uint8

const (
	//Why: Keep zero value as GateUnknown so omitted/uninitialized specs fail closed in BuildCatalog.
	GateUnknown FeatureGate = iota
	GateAlways
	GateEditApplyPatch
	GateEditFile
	GateSharedAssets
	GatePreview
	GateSubagentReview
	GateSubagentDispatch
	GateBlender
	GateComfyUI
	GateCustomAPI
)

// FeatureFlags captures deployment-level feature switches derived from config.
// Per-client RBAC toggles (allow_subagent_review, allow_subagent_dispatch, etc.)
// are intentionally excluded and evaluated exclusively in internal/security.
type FeatureFlags struct {
	EditApplyPatch   bool
	EditFile         bool
	SharedAssets     bool
	Preview          bool
	SubagentReview   bool
	SubagentDispatch bool
	Blender          bool
	ComfyUI          bool
}

// ToolSpec describes a single tool's immutable metadata in the catalog.
type ToolSpec struct {
	Name           string
	Domain         Domain
	Access         AccessClass
	RequiresBGTask bool
	Gate           FeatureGate
}

// ValidateToolName enforces the global canonical tool naming invariant:
// ^[a-z][a-z0-9_]{1,63}$ (2 to 64 ASCII lowercase alphanumeric/underscore chars).
func ValidateToolName(name string) error {
	if len(name) < 2 || len(name) > 64 {
		return fmt.Errorf("invalid tool name %q: must match ^[a-z][a-z0-9_]{1,63}$", name)
	}
	if name[0] < 'a' || name[0] > 'z' {
		return fmt.Errorf("invalid tool name %q: must match ^[a-z][a-z0-9_]{1,63}$", name)
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return fmt.Errorf("invalid tool name %q: must match ^[a-z][a-z0-9_]{1,63}$", name)
	}
	return nil
}

// BuiltInSpecs returns a fresh copy of the static manifest of all built-in MCP tools.
func BuiltInSpecs() []ToolSpec {
	return []ToolSpec{
		{Name: "list_workspaces", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GateAlways},
		{Name: "list_dir", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GateAlways},
		{Name: "read_file", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GateAlways},
		{Name: "read_media", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GateAlways},
		{Name: "search_code", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GateAlways},
		{Name: "create_preview_link", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GatePreview},
		{Name: "review_code", Domain: DomainBuiltin, Access: AccessReadOnly, Gate: GateSubagentReview},
		{Name: "git_workflow", Domain: DomainBuiltin, Access: AccessMixed, Gate: GateAlways},
		{Name: "forge_workflow", Domain: DomainBuiltin, Access: AccessMixed, Gate: GateAlways},
		{Name: "bg_task", Domain: DomainBuiltin, Access: AccessMixed, Gate: GateAlways},
		{Name: "shared_assets", Domain: DomainBuiltin, Access: AccessMixed, Gate: GateSharedAssets},
		{Name: "runtime_ops", Domain: DomainBuiltin, Access: AccessMixed, Gate: GateAlways},
		{Name: "apply_patch", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateEditApplyPatch},
		{Name: "edit_file", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateEditFile},
		{Name: "run_bash", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateAlways},
		{Name: "run_python", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateAlways},
		{Name: "start_bg", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateAlways},
		{Name: "devcontainer_control", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateAlways},
		{Name: "dispatch_subagent", Domain: DomainBuiltin, Access: AccessWrite, Gate: GateSubagentDispatch},
	}
}

// FixedSideloadSpecs returns a fresh copy of the compile-time fixed sideload tools.
// These names are permanently reserved in the Catalog regardless of whether configured.
func FixedSideloadSpecs() []ToolSpec {
	return []ToolSpec{
		{Name: "blender_run", Domain: DomainSideload, Access: AccessWrite, RequiresBGTask: true, Gate: GateBlender},
		{Name: "comfyui_run", Domain: DomainSideload, Access: AccessWrite, RequiresBGTask: true, Gate: GateComfyUI},
	}
}

// BuiltinEnabled reports whether a static built-in or fixed sideload tool is enabled
// under the given deployment-level FeatureFlags.
// GateUnknown and GateCustomAPI always return false (custom API tools are enabled via per-tool config).
func BuiltinEnabled(spec ToolSpec, flags FeatureFlags) bool {
	switch spec.Gate {
	case GateAlways:
		return true
	case GateEditApplyPatch:
		return flags.EditApplyPatch
	case GateEditFile:
		return flags.EditFile
	case GateSharedAssets:
		return flags.SharedAssets
	case GatePreview:
		return flags.Preview
	case GateSubagentReview:
		return flags.SubagentReview
	case GateSubagentDispatch:
		return flags.SubagentDispatch
	case GateBlender:
		return flags.Blender
	case GateComfyUI:
		return flags.ComfyUI
	default:
		return false
	}
}

// Catalog is an immutable, globally unique registry of all known tools (built-in,
// fixed sideload, and declared custom API tools).
type Catalog struct {
	byName map[string]ToolSpec
	sorted []ToolSpec
}

// BuildCatalog validates and seals a globally unique tool catalog.
func BuildCatalog(specs []ToolSpec) (*Catalog, error) {
	byName := make(map[string]ToolSpec, len(specs))
	sorted := make([]ToolSpec, 0, len(specs))
	for _, sp := range specs {
		if err := ValidateToolName(sp.Name); err != nil {
			return nil, err
		}
		if sp.Domain != DomainBuiltin && sp.Domain != DomainSideload {
			return nil, fmt.Errorf("tool %q has invalid domain %d", sp.Name, sp.Domain)
		}
		if sp.Access != AccessReadOnly && sp.Access != AccessMixed && sp.Access != AccessWrite {
			return nil, fmt.Errorf("tool %q has invalid access class %d", sp.Name, sp.Access)
		}
		if sp.Gate == GateUnknown || sp.Gate > GateCustomAPI {
			return nil, fmt.Errorf("tool %q has invalid feature gate %d", sp.Name, sp.Gate)
		}
		if _, dup := byName[sp.Name]; dup {
			return nil, fmt.Errorf("duplicate tool name %q in catalog", sp.Name)
		}
		byName[sp.Name] = sp
		sorted = append(sorted, sp)
	}
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Name < sorted[j].Name
	})
	return &Catalog{byName: byName, sorted: sorted}, nil
}

// Lookup returns the ToolSpec for name if present in the catalog.
func (c *Catalog) Lookup(name string) (ToolSpec, bool) {
	if c == nil {
		return ToolSpec{}, false
	}
	sp, ok := c.byName[name]
	return sp, ok
}

// Contains reports whether name exists in the catalog.
func (c *Catalog) Contains(name string) bool {
	_, ok := c.Lookup(name)
	return ok
}

// Len returns the number of tools in the catalog.
func (c *Catalog) Len() int {
	if c == nil {
		return 0
	}
	return len(c.sorted)
}

// All returns a defensive copy of all ToolSpecs sorted by Name.
func (c *Catalog) All() []ToolSpec {
	if c == nil || len(c.sorted) == 0 {
		return nil
	}
	out := make([]ToolSpec, len(c.sorted))
	copy(out, c.sorted)
	return out
}

// ByDomain returns a defensive copy of all ToolSpecs belonging to d, sorted by Name.
func (c *Catalog) ByDomain(d Domain) []ToolSpec {
	if c == nil || len(c.sorted) == 0 {
		return nil
	}
	var out []ToolSpec
	for _, sp := range c.sorted {
		if sp.Domain == d {
			out = append(out, sp)
		}
	}
	return out
}

// EnabledSet is an immutable set of enabled tool names.
type EnabledSet struct {
	set    map[string]struct{}
	sorted []string
}

// NewEnabledSet constructs an immutable EnabledSet from the provided tool names.
func NewEnabledSet(names ...string) EnabledSet {
	if len(names) == 0 {
		return EnabledSet{}
	}
	set := make(map[string]struct{}, len(names))
	sorted := make([]string, 0, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if _, dup := set[name]; dup {
			continue
		}
		set[name] = struct{}{}
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	return EnabledSet{set: set, sorted: sorted}
}

// Contains reports whether name is in the enabled set.
func (s EnabledSet) Contains(name string) bool {
	_, ok := s.set[name]
	return ok
}

// Len returns the number of tools in the enabled set.
func (s EnabledSet) Len() int {
	return len(s.sorted)
}

// Names returns a defensive copy of the sorted tool names.
func (s EnabledSet) Names() []string {
	if len(s.sorted) == 0 {
		return nil
	}
	out := make([]string, len(s.sorted))
	copy(out, s.sorted)
	return out
}

// Equal reports whether s and other contain the exact same tool names.
func (s EnabledSet) Equal(other EnabledSet) bool {
	if len(s.sorted) != len(other.sorted) {
		return false
	}
	for i := range s.sorted {
		if s.sorted[i] != other.sorted[i] {
			return false
		}
	}
	return true
}

// Diff returns sorted tool names present only in s and only in other.
func (s EnabledSet) Diff(other EnabledSet) (onlyInSelf, onlyInOther []string) {
	for _, name := range s.sorted {
		if !other.Contains(name) {
			onlyInSelf = append(onlyInSelf, name)
		}
	}
	for _, name := range other.sorted {
		if !s.Contains(name) {
			onlyInOther = append(onlyInOther, name)
		}
	}
	return onlyInSelf, onlyInOther
}
