package toolmeta

import (
	"reflect"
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
			specs: []ToolSpec{{Name: "my_tool", Domain: DomainSideload, Access: AccessClassUnknown}},
		},
		{
			name:  "zero domain",
			specs: []ToolSpec{{Name: "my_tool", Domain: DomainUnknown, Access: AccessReadOnly}},
		},
		{
			name:  "invalid tool name uppercase",
			specs: []ToolSpec{{Name: "MyTool", Domain: DomainSideload, Access: AccessReadOnly}},
		},
		{
			name:  "invalid tool name too short",
			specs: []ToolSpec{{Name: "a", Domain: DomainSideload, Access: AccessReadOnly}},
		},
		{
			name: "duplicate name",
			specs: []ToolSpec{
				{Name: "bg_task", Domain: DomainBuiltin, Access: AccessMixed},
				{Name: "bg_task", Domain: DomainSideload, Access: AccessReadOnly},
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
}
