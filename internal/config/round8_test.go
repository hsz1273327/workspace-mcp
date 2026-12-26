package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestValidateAssetsConfig_RejectsOverlappingInboxOutbox(t *testing.T) {
	base := AssetsConfig{
		MaxImportBytes: 1024,
		MaxExportBytes: 1024,
		SyncTimeout:    Duration{Duration: 5 * time.Second},
	}
	cases := [][2]string{
		{"/shared/assets", "/shared/assets"},
		{"/shared/assets", "/shared/assets/outbox"},
		{"/shared/assets/inbox", "/shared/assets"},
	}
	for _, pair := range cases {
		cfg := base
		cfg.InboxDir = pair[0]
		cfg.OutboxDir = pair[1]
		if err := validateAssetsConfig(cfg, ""); err == nil {
			t.Errorf("expected overlap error for inbox=%q outbox=%q", pair[0], pair[1])
		}
	}

	cfgOK := base
	cfgOK.InboxDir = "/shared/assets/inbox"
	cfgOK.OutboxDir = "/shared/assets/outbox"
	if err := validateAssetsConfig(cfgOK, ""); err != nil {
		t.Fatalf("expected sibling inbox/outbox to pass, got %v", err)
	}
}

func TestValidatePreviewConfig_RejectsUserinfoQueryFragment(t *testing.T) {
	for _, bad := range []string{
		"https://user:pass@mcp.example.com",
		"https://mcp.example.com?foo=bar",
		"https://mcp.example.com#frag",
	} {
		err := validatePreviewConfig(PreviewConfig{
			RedisURL:     "redis://127.0.0.1:6379/0",
			PublicURL:    bad,
			DefaultTTL:   Duration{Duration: 10 * time.Minute},
			MaxTTL:       Duration{Duration: time.Hour},
			MaxFileBytes: 1024,
			DialTimeout:  Duration{Duration: 2 * time.Second},
			IOTimeout:    Duration{Duration: 2 * time.Second},
		}, "", "", "", false)
		if err == nil {
			t.Errorf("expected error for preview.public_url %q", bad)
		}
	}
}

func TestValidateAssetsConfig_RejectsSymlinkOverlap(t *testing.T) {
	tmp := t.TempDir()
	inbox := filepath.Join(tmp, "inbox")
	if err := os.MkdirAll(filepath.Join(inbox, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir inbox: %v", err)
	}
	outboxLink := filepath.Join(tmp, "outbox-link")
	if err := os.Symlink(filepath.Join(inbox, "sub"), outboxLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	err := validateAssetsConfig(AssetsConfig{
		InboxDir:       inbox,
		OutboxDir:      outboxLink,
		MaxImportBytes: 1024,
		MaxExportBytes: 1024,
		SyncTimeout:    Duration{Duration: 5 * time.Second},
	}, "")
	if err == nil {
		t.Fatal("expected symlinked outbox inside inbox to be rejected")
	}
}
