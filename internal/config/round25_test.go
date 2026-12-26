package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestValidate_RejectsAssetsOverlapWithWorkspaceRoot(t *testing.T) {
	base := t.TempDir()
	wsRoot := filepath.Join(base, "workspaces")

	cases := []struct {
		name    string
		inbox   string
		outbox  string
		wantErr string
	}{
		{
			name:    "inbox inside workspace root",
			inbox:   filepath.Join(wsRoot, "github.com", "org", "repo"),
			wantErr: "assets.inbox_dir must not overlap workspace.root",
		},
		{
			name:    "inbox equals workspace root",
			inbox:   wsRoot,
			wantErr: "assets.inbox_dir must not overlap workspace.root",
		},
		{
			name:    "inbox is parent of workspace root",
			inbox:   base,
			wantErr: "assets.inbox_dir must not overlap workspace.root",
		},
		{
			name:    "outbox inside workspace root",
			outbox:  filepath.Join(wsRoot, "exports"),
			wantErr: "assets.outbox_dir must not overlap workspace.root",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Default()
			cfg.Auth.LocalDevBypass = true
			cfg.Workspace.Root = wsRoot
			cfg.Sideload.Assets.InboxDir = tc.inbox
			cfg.Sideload.Assets.OutboxDir = tc.outbox
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	cfg := Default()
	cfg.Auth.LocalDevBypass = true
	cfg.Workspace.Root = wsRoot
	cfg.Sideload.Assets.InboxDir = filepath.Join(base, "inbox")
	cfg.Sideload.Assets.OutboxDir = filepath.Join(base, "outbox")
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected non-overlapping sibling asset dirs to pass, got: %v", err)
	}
}
