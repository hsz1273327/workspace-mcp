package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestR14_LoadPreservesUnquotedHashInConfigScalars(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	raw := fmt.Sprintf(`
auth:
  local_dev_bypass: true
workspace:
  root: %q
sideload:
  assets:
    sync_payload: release#v1 # trailing comment
notifications:
  email:
    subject_prefix: "[workspace#mcp]"
`, dir)
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := loadConfigForTest(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Sideload.Assets.SyncPayload; got != "release#v1" {
		t.Fatalf("SyncPayload = %q, want %q", got, "release#v1")
	}
	if got := cfg.Notifications.Email.SubjectPrefix; got != "[workspace#mcp]" {
		t.Fatalf("SubjectPrefix = %q, want %q", got, "[workspace#mcp]")
	}
}
