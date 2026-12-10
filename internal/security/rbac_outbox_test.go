package security

import "testing"

func TestRBACSharedSpaceWriteDefaultDenyAndGrants(t *testing.T) {
	if !IsSharedSpaceWriteTool("export_asset") || !IsSharedSpaceWriteTool("sync_outbox") {
		t.Fatal("expected export_asset and sync_outbox to be classified as shared-space write tools")
	}
	if IsSharedSpaceWriteTool("list_inbox") || IsSharedSpaceWriteTool("import_asset") || IsSharedSpaceWriteTool("sync_inbox") {
		t.Fatal("inbox read/sync tools must not be classified as shared-space write tools")
	}

	if _, err := NewClientAuthorizer(map[string]ClientPolicy{
		"bad-ro": {Role: RoleReadOnly, AllowSharedSpaceWrite: true},
	}); err == nil {
		t.Fatal("expected error for readonly client with AllowSharedSpaceWrite=true")
	}

	authz, err := NewClientAuthorizer(map[string]ClientPolicy{
		"admin-default":   {Role: RoleAdmin},
		"dev-default":     {Role: RoleDeveloper},
		"legacy-default":  {},
		"dev-writer":      {Role: RoleDeveloper, AllowSharedSpaceWrite: true},
		"admin-writer":    {Role: RoleAdmin, AllowSharedSpaceWrite: true, DeniedTools: []string{"sync_outbox"}},
		"explicit-export": {AllowedTools: []string{"list_inbox", "export_asset"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer: %v", err)
	}

	for _, cid := range []string{"admin-default", "dev-default", "legacy-default"} {
		if authz.AllowTool(cid, "export_asset") {
			t.Fatalf("expected export_asset denied by default for %q", cid)
		}
		if authz.AllowTool(cid, "sync_outbox") {
			t.Fatalf("expected sync_outbox denied by default for %q", cid)
		}
		if !authz.AllowTool(cid, "list_inbox") || !authz.AllowTool(cid, "import_asset") {
			t.Fatalf("expected inbox read/import tools allowed for %q", cid)
		}
	}

	if !authz.AllowTool("dev-writer", "export_asset") || !authz.AllowTool("dev-writer", "sync_outbox") {
		t.Fatal("expected dev-writer to be allowed both export_asset and sync_outbox")
	}

	if !authz.AllowTool("admin-writer", "export_asset") {
		t.Fatal("expected admin-writer to be allowed export_asset")
	}
	if authz.AllowTool("admin-writer", "sync_outbox") {
		t.Fatal("expected denied_tools to override allow_shared_space_write for sync_outbox")
	}

	if !authz.AllowTool("explicit-export", "export_asset") {
		t.Fatal("expected explicit-export to be allowed export_asset via allowed_tools")
	}
	if authz.AllowTool("explicit-export", "sync_outbox") {
		t.Fatal("expected explicit-export to be denied sync_outbox")
	}
}
