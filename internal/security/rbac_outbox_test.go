package security

import "testing"

func TestRBACSharedSpaceWriteDefaultDenyAndGrants(t *testing.T) {
	if !IsSharedSpaceWriteTool("shared_assets") {
		t.Fatal("expected shared_assets to be classified as shared-space write-capable tool")
	}
	if IsSharedSpaceWriteTool("read_media") || IsSharedSpaceWriteTool("bg_task") {
		t.Fatal("non-shared-assets tools must not be classified as shared-space write tools")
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
		"export-extra": {AllowedTools: []string{"shared_assets"}, AllowSharedSpaceWrite: true},
	}); err == nil {
		t.Fatal("expected single-writer error when developer and allow_shared_space_write client coexist")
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
		if authz.AllowSharedSpaceWrite(name) {
			t.Fatalf("expected shared-space write denied by default for %q", name)
		}
		if !authz.AllowTool(name, "shared_assets") || !authz.AllowWrite(name) {
			t.Fatalf("expected shared_assets tool and workspace write allowed for %q", name)
		}
	}

	// Developer with AllowSharedSpaceWrite=true gets shared-space write permission
	devWriter, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev-writer": {Role: RoleDeveloper, AllowSharedSpaceWrite: true},
		"rev-1":      {Role: RoleReviewer},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(dev-writer): %v", err)
	}
	if !devWriter.AllowSharedSpaceWrite("dev-writer") {
		t.Fatal("expected dev-writer to be allowed shared-space write")
	}
	if devWriter.AllowSharedSpaceWrite("rev-1") {
		t.Fatal("expected rev-1 to be denied shared-space write")
	}

	// denied_tools overrides AllowSharedSpaceWrite for shared_assets
	devDenied, err := NewClientAuthorizer(map[string]ClientPolicy{
		"dev-writer": {Role: RoleDeveloper, AllowSharedSpaceWrite: true, DeniedTools: []string{"shared_assets"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(dev-denied): %v", err)
	}
	if devDenied.AllowTool("dev-writer", "shared_assets") || devDenied.AllowSharedSpaceWrite("dev-writer") {
		t.Fatal("expected denied_tools to override allow_shared_space_write for shared_assets")
	}

	// Explicit allowed_tools naming shared_assets without allow_shared_space_write is read-only.
	explicitRO, err := NewClientAuthorizer(map[string]ClientPolicy{
		"explicit-ro": {AllowedTools: []string{"shared_assets"}},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(explicit-ro): %v", err)
	}
	if !explicitRO.AllowTool("explicit-ro", "shared_assets") {
		t.Fatal("expected explicit-ro to retain shared_assets allowlist access")
	}
	if explicitRO.AllowWrite("explicit-ro") || explicitRO.AllowSharedSpaceWrite("explicit-ro") {
		t.Fatal("expected explicit-ro to have neither write nor shared-space write capability")
	}

	// Explicit allowed_tools + allow_shared_space_write grants shared-space write capability.
	explicitGrant, err := NewClientAuthorizer(map[string]ClientPolicy{
		"explicit-grant": {AllowedTools: []string{"shared_assets"}, AllowSharedSpaceWrite: true},
	})
	if err != nil {
		t.Fatalf("NewClientAuthorizer(explicit-grant): %v", err)
	}
	if !explicitGrant.AllowTool("explicit-grant", "shared_assets") || !explicitGrant.AllowSharedSpaceWrite("explicit-grant") {
		t.Fatal("expected explicit-grant to be allowed shared_assets write with allow_shared_space_write=true")
	}
}
