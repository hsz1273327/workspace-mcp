package toolmeta

import (
	"reflect"
	"strings"
	"testing"
)

func TestBuildCatalogBuiltInAndFixedSideload(t *testing.T) {
	specs := append(BuiltInSpecs(), FixedSideloadSpecs()...)
	cat, err := BuildCatalog(specs)
	if err != nil {
		t.Fatalf("BuildCatalog failed: %v", err)
	}
	if cat.Len() != len(specs) {
		t.Fatalf("expected %d specs, got %d", len(specs), cat.Len())
	}

	for _, tc := range []struct {
		name   string
		domain Domain
		access AccessClass
		bg     bool
		roHint bool
	}{
		{"read_file", DomainBuiltin, AccessReadOnly, false, true},
		{"review_code", DomainBuiltin, AccessReadOnly, false, true},
		{"git_workflow", DomainBuiltin, AccessMixed, false, false},
		{"forge_workflow", DomainBuiltin, AccessMixed, false, false},
		{"bg_task", DomainBuiltin, AccessMixed, false, false},
		{"shared_assets", DomainBuiltin, AccessMixed, false, false},
		{"runtime_ops", DomainBuiltin, AccessMixed, false, false},
		{"devcontainer_control", DomainBuiltin, AccessWrite, false, false},
		{"blender_run", DomainSideload, AccessWrite, true, false},
		{"comfyui_run", DomainSideload, AccessWrite, true, false},
	} {
		sp, ok := cat.Lookup(tc.name)
		if !ok {
			t.Fatalf("expected %q in catalog", tc.name)
		}
		if sp.Domain != tc.domain || sp.Access != tc.access || sp.RequiresBGTask != tc.bg || sp.Access.ReadOnlyHint() != tc.roHint {
			t.Fatalf("spec %q mismatch: got %+v", tc.name, sp)
		}
	}
}

func TestBuildCatalogRejectsInvalidAndDuplicate(t *testing.T) {
	cases := []struct {
		name  string
		specs []ToolSpec
	}{
		{
			name:  "zero access class",
			specs: []ToolSpec{{Name: "my_tool", Domain: DomainSideload, Access: AccessClassUnknown, Gate: GateAlways}},
		},
		{
			name:  "zero domain",
			specs: []ToolSpec{{Name: "my_tool", Domain: DomainUnknown, Access: AccessReadOnly, Gate: GateAlways}},
		},
		{
			name:  "zero feature gate",
			specs: []ToolSpec{{Name: "my_tool", Domain: DomainSideload, Access: AccessReadOnly}},
		},
		{
			name:  "out of range feature gate",
			specs: []ToolSpec{{Name: "my_tool", Domain: DomainSideload, Access: AccessReadOnly, Gate: FeatureGate(99)}},
		},
		{
			name:  "invalid tool name uppercase",
			specs: []ToolSpec{{Name: "MyTool", Domain: DomainSideload, Access: AccessReadOnly, Gate: GateAlways}},
		},
		{
			name:  "invalid tool name too short",
			specs: []ToolSpec{{Name: "a", Domain: DomainSideload, Access: AccessReadOnly, Gate: GateAlways}},
		},
		{
			name: "duplicate name",
			specs: []ToolSpec{
				{Name: "bg_task", Domain: DomainBuiltin, Access: AccessMixed, Gate: GateAlways},
				{Name: "bg_task", Domain: DomainSideload, Access: AccessReadOnly, Gate: GateAlways},
			},
		},
	}
	for _, tc := range cases {
		if _, err := BuildCatalog(tc.specs); err == nil {
			t.Fatalf("expected error for %s, got nil", tc.name)
		}
	}
}

func TestEnabledSetOperations(t *testing.T) {
	a := NewEnabledSet("read_file", "bg_task", "read_file")
	b := NewEnabledSet("bg_task", "read_file")
	c := NewEnabledSet("bg_task", "run_bash")

	if !a.Equal(b) {
		t.Fatalf("expected a.Equal(b)")
	}
	if a.Equal(c) {
		t.Fatalf("expected !a.Equal(c)")
	}
	if !a.Contains("bg_task") || a.Contains("run_bash") {
		t.Fatalf("unexpected Contains results")
	}
	onlyA, onlyC := a.Diff(c)
	if !reflect.DeepEqual(onlyA, []string{"read_file"}) || !reflect.DeepEqual(onlyC, []string{"run_bash"}) {
		t.Fatalf("unexpected diff: onlyA=%v onlyC=%v", onlyA, onlyC)
	}
}

func TestBuiltinEnabledFeatureFlags(t *testing.T) {
	flags := FeatureFlags{SharedAssets: true, Preview: false, SubagentReview: true, Blender: true}
	for _, sp := range append(BuiltInSpecs(), FixedSideloadSpecs()...) {
		got := BuiltinEnabled(sp, flags)
		switch sp.Name {
		case "shared_assets", "review_code", "blender_run", "list_workspaces":
			if !got {
				t.Fatalf("expected %q enabled", sp.Name)
			}
		case "create_preview_link", "dispatch_subagent", "comfyui_run":
			if got {
				t.Fatalf("expected %q disabled", sp.Name)
			}
		}
	}
	if BuiltinEnabled(ToolSpec{Name: "custom_x", Domain: DomainSideload, Access: AccessReadOnly, Gate: GateCustomAPI}, flags) {
		t.Fatal("expected GateCustomAPI to return false in BuiltinEnabled")
	}
	if BuiltinEnabled(ToolSpec{Name: "unknown_x", Domain: DomainSideload, Access: AccessReadOnly, Gate: GateUnknown}, flags) {
		t.Fatal("expected GateUnknown to return false in BuiltinEnabled")
	}
}

func TestValidateToolNameBoundariesAndDefensiveCopies(t *testing.T) {
	maxName := "a" + strings.Repeat("b", 63)
	if err := ValidateToolName(maxName); err != nil {
		t.Fatalf("expected 64-char name valid, got %v", err)
	}
	if err := ValidateToolName(maxName + "c"); err == nil {
		t.Fatal("expected 65-char name rejected")
	}
	if err := ValidateToolName("tool_1_ok"); err != nil {
		t.Fatalf("expected underscore/digit name valid, got %v", err)
	}
	if err := ValidateToolName("tool_中文"); err == nil {
		t.Fatal("expected non-ASCII tool name rejected")
	}

	var nilCat *Catalog
	if nilCat.Len() != 0 || nilCat.Contains("read_file") || nilCat.All() != nil || nilCat.ByDomain(DomainBuiltin) != nil {
		t.Fatal("expected nil Catalog receiver methods to fail closed")
	}

	cat, err := BuildCatalog(BuiltInSpecs())
	if err != nil {
		t.Fatalf("BuildCatalog failed: %v", err)
	}
	all := cat.All()
	all[0].Name = "mutated"
	if cat.All()[0].Name == "mutated" {
		t.Fatal("Catalog.All did not return a defensive copy")
	}
	es := NewEnabledSet("read_file", "bg_task")
	names := es.Names()
	names[0] = "mutated"
	if es.Names()[0] == "mutated" {
		t.Fatal("EnabledSet.Names did not return a defensive copy")
	}
	var empty EnabledSet
	if !empty.Equal(NewEnabledSet()) || empty.Len() != 0 || empty.Names() != nil {
		t.Fatal("expected zero EnabledSet to behave as empty set")
	}
}
