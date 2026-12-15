package security

import "testing"

func TestRBACSharedSpaceWriteDefaultDenyAndGrants(t *testing.T) {
	if !IsSharedSpaceWriteTool("export_asset") || !IsSharedSpaceWriteTool("sync_outbox") {
		t.Fatal("expected export_asset and sync_outbox to be classified as shared-space write tools")
	}
	if IsSharedSpaceWriteTool("list_inbox") || IsSharedSpaceWriteTool("import_asset") || IsSharedSpaceWriteTool("sync_inbox") {
		t.Fatal("inbox read/sync tools must not be classified as shared-space write tools")
	}

	// reviewer + AllowSharedSpaceWrite must be rejected
	if _, err := NewClientAuthorizer(map[string]ClientPolicy{
		"bad-rev": {Role: RoleReviewer, AllowSharedSpaceWrite: true},
	}); err == nil {
		t.Fatal("expected error for reviewer client with AllowSharedSpaceWrite=true")
	}

	// Single-writer enforcement also catches shared-space write + developer conflict
	if _, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev-1":        {Role: RoleDeveloper},
		"export-extra": {AllowedTools: []string{"list_inbox", "export_asset"}, AllowSharedSpaceWrite: true},
	}); err == nil {
		t.Fatal("expected single-writer error when developer and export_asset client coexist")
	}

	// Default-deny for developer and legacy clients without AllowSharedSpaceWrite
	for name, pol := range map[string]ClientPolicy{
		"dev-default":    {Role: RoleDeveloper},
		"legacy-default": {},
	} {
		authz, err := NewClientAuthorizer(map[string]ClientPolicy{
			name:        pol,
			"reviewer1": {Role: RoleReviewer},
		})
		if err != nil {
			t.Fatalf("NewClientAuthorizer(%s): %v", name, err)
		}
		if authz.AllowTool(name, "export_asset") || authz.AllowTool(name, "sync_outbox") {
			t.Fatalf("expected export_asset and sync_outbox denied by default for %q", name)
		}
		if !authz.AllowTool(name, "list_inbox") || !authz.AllowTool(name, "import_asset") {
			t.Fatalf("expected inbox read/import tools allowed for %q", name)
		}
	}

	// Developer with AllowSharedSpaceWrite=true gets both export_asset and sync_outbox
	devWriter, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev-writer": {Role: RoleDeveloper, AllowSharedSpaceWrite: true},
		"rev-1":      {Role: RoleReviewer},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(dev-writer): %v", err)
	}
	if !devWriter.AllowTool("dev-writer", "export_asset") || !devWriter.AllowTool("dev-writer", "sync_outbox") {
		t.Fatal("expected dev-writer to be allowed both export_asset and sync_outbox")
	}

	// denied_tools overrides AllowSharedSpaceWrite for sync_outbox
	devExportOnly, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev-writer": {Role: RoleDeveloper, AllowSharedSpaceWrite: true, DeniedTools: []string{"sync_outbox"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(dev-export-only): %v", err)
	}
	if !devExportOnly.AllowTool("dev-writer", "export_asset") {
		t.Fatal("expected dev-writer to be allowed export_asset")
	}
	if devExportOnly.AllowTool("dev-writer", "sync_outbox") {
		t.Fatal("expected denied_tools to override allow_shared_space_write for sync_outbox")
	}

	// Explicit allowed_tools naming export_asset is still denied unless allow_shared_space_write=true.
	explicitExport, err := NewClientAuthorizer(map[string]ClientPolicy{
		"explicit-export": {AllowedTools: []string{"list_inbox", "export_asset"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(explicit-export): %v", err)
	}
	if explicitExport.AllowTool("explicit-export", "export_asset") {
		t.Fatal("expected explicit-export to be denied export_asset without allow_shared_space_write=true")
	}
	if !explicitExport.AllowTool("explicit-export", "list_inbox") {
		t.Fatal("expected explicit-export to retain list_inbox allowlist access")
	}
	if explicitExport.AllowTool("explicit-export", "sync_outbox") {
		t.Fatal("expected explicit-export to be denied sync_outbox")
	}

	// Explicit allowed_tools + allow_shared_space_write grants shared-space write tools.
	explicitGrant, err := NewClientAuthorizer(map[string]ClientPolicy{
		"explicit-grant": {AllowedTools: []string{"list_inbox", "export_asset"}, AllowSharedSpaceWrite: true},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(explicit-grant): %v", err)
	}
	if !explicitGrant.AllowTool("explicit-grant", "export_asset") {
		t.Fatal("expected explicit-grant to be allowed export_asset with allow_shared_space_write=true")
	}
	if !explicitGrant.AllowTool("explicit-grant", "sync_outbox") {
		t.Fatal("expected explicit-grant to be allowed sync_outbox with allow_shared_space_write=true")
	}
}
