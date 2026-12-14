package config

import "testing"

func TestReadOnlyRBACToolNamesIncludesCreatePreviewLink(t *testing.T) {
	if _, ok := readOnlyRBACToolNames["create_preview_link"]; !ok {
		t.Fatal("readOnlyRBACToolNames must include create_preview_link")
	}
	if _, ok := validRBACToolNames["create_preview_link"]; !ok {
		t.Fatal("validRBACToolNames must include create_preview_link")
	}
}

func TestClientHasWriteCapability_CreatePreviewLinkIsReadOnly(t *testing.T) {
	c := BuiltinOAuthClientConfig{
		Role:         "reviewer",
		AllowedTools: []string{"read_file", "create_preview_link"},
	}
	if clientHasWriteCapability(c) {
		t.Fatal("expected client allowing only read_file and create_preview_link to be read-only")
	}
}
