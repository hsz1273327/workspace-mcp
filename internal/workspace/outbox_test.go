package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestExportAssetAndUnifiedCrossRepoTransfer(t *testing.T) {
	wsRoot := t.TempDir()
	inboxDir := t.TempDir()
	outboxDir := t.TempDir()

	repoA := filepath.Join(wsRoot, "github.com", "acme", "repo-a")
	repoB := filepath.Join(wsRoot, "github.com", "acme", "repo-b")
	for _, d := range []string{repoA, repoB} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.WriteFile(filepath.Join(inboxDir, "from-human.txt"), []byte("human-asset"), 0o644); err != nil {
		t.Fatalf("write inbox file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoA, "artifact.txt"), []byte("built-by-repo-a"), 0o644); err != nil {
		t.Fatalf("write repo-a artifact: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	aliasA := security.WorkspaceAlias("github.com/acme/repo-a")
	expRes, err := svc.ExportAsset(outboxDir, aliasA+"/artifact.txt", "reports/artifact.txt", 1024, false)
	if err != nil {
		t.Fatalf("ExportAsset: %v", err)
	}
	if expRes.Dest != "outbox/reports/artifact.txt" {
		t.Fatalf("Dest = %q, want outbox/reports/artifact.txt", expRes.Dest)
	}
	if expRes.Project != "github.com/acme/repo-a" || expRes.Overwritten {
		t.Fatalf("unexpected ExportAssetResult: %+v", expRes)
	}

	if _, err := svc.ExportAsset(outboxDir, aliasA+"/artifact.txt", "reports/artifact.txt", 1024, false); err == nil {
		t.Fatal("expected overwrite=false error on existing outbox file")
	}
	if err := os.WriteFile(filepath.Join(repoA, "artifact.txt"), []byte("built-by-repo-a-v2"), 0o644); err != nil {
		t.Fatalf("update repo-a artifact: %v", err)
	}
	expRes2, err := svc.ExportAsset(outboxDir, aliasA+"/artifact.txt", "reports/artifact.txt", 1024, true)
	if err != nil {
		t.Fatalf("ExportAsset overwrite=true: %v", err)
	}
	if !expRes2.Overwritten {
		t.Fatal("expected Overwritten=true")
	}

	listRes, err := svc.ListSharedAssets(inboxDir, outboxDir, "", 3, 100)
	if err != nil {
		t.Fatalf("ListSharedAssets: %v", err)
	}
	foundInbox := false
	foundOutbox := false
	for _, e := range listRes.Entries {
		if e.Path == "from-human.txt" && e.Scope == "inbox" {
			foundInbox = true
		}
		if e.Path == "outbox/reports/artifact.txt" && e.Scope == "outbox" {
			foundOutbox = true
		}
	}
	if !foundInbox || !foundOutbox {
		t.Fatalf("expected both inbox and outbox entries in unified listing, got %+v", listRes.Entries)
	}

	subRes, err := svc.ListSharedAssets(inboxDir, outboxDir, "outbox/reports", 2, 100)
	if err != nil {
		t.Fatalf("ListSharedAssets(outbox/reports): %v", err)
	}
	if len(subRes.Entries) != 1 || subRes.Entries[0].Path != "outbox/reports/artifact.txt" {
		t.Fatalf("unexpected subRes: %+v", subRes.Entries)
	}

	aliasB := security.WorkspaceAlias("github.com/acme/repo-b")
	impOutbox, err := svc.ImportAssetFromShared(inboxDir, outboxDir, expRes2.Dest, aliasB+"/imported/artifact.txt", 1024, false)
	if err != nil {
		t.Fatalf("ImportAssetFromShared(outbox): %v", err)
	}
	if impOutbox.Source != "outbox/reports/artifact.txt" {
		t.Fatalf("impOutbox.Source = %q", impOutbox.Source)
	}
	gotBytes, err := os.ReadFile(filepath.Join(repoB, "imported", "artifact.txt"))
	if err != nil || string(gotBytes) != "built-by-repo-a-v2" {
		t.Fatalf("imported content = %q err=%v", string(gotBytes), err)
	}

	impInbox, err := svc.ImportAssetFromShared(inboxDir, outboxDir, "from-human.txt", aliasB+"/imported/human.txt", 1024, false)
	if err != nil {
		t.Fatalf("ImportAssetFromShared(inbox): %v", err)
	}
	if impInbox.Source != "from-human.txt" {
		t.Fatalf("impInbox.Source = %q", impInbox.Source)
	}
}

func TestExportAssetSecurityChecks(t *testing.T) {
	wsRoot := t.TempDir()
	outboxDir := t.TempDir()
	repoA := filepath.Join(wsRoot, "github.com", "acme", "repo-a")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoA, "big.bin"), []byte("0123456789abcdef"), 0o644); err != nil {
		t.Fatalf("write big.bin: %v", err)
	}
	if err := os.Symlink(filepath.Join(wsRoot, "outside.txt"), filepath.Join(outboxDir, "link.txt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	src := "github.com/acme/repo-a/big.bin"

	cases := []struct {
		name      string
		source    string
		dest      string
		maxBytes  int64
		overwrite bool
		wantErr   string
	}{
		{"traversal", src, "../escape.bin", 1024, false, "invalid destination"},
		{"absolute", src, "/tmp/escape.bin", 1024, false, "relative path"},
		{"dotfile", src, ".hidden.bin", 1024, false, "hidden"},
		{"partial", src, "file.partial", 1024, false, ".partial"},
		{"symlink dest", src, "link.txt", 1024, true, "symlink"},
		{"size cap", src, "ok.bin", 8, false, "exceeds max_export_bytes"},
		{"dir source", "github.com/acme/repo-a", "dir.bin", 1024, false, "not a regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.ExportAsset(outboxDir, tc.source, tc.dest, tc.maxBytes, tc.overwrite)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ExportAsset(%s) err = %v, want substring %q", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestExportAssetRejectsHiddenSourcePaths(t *testing.T) {
	root := t.TempDir()
	outbox := t.TempDir()
	repo := filepath.Join(root, "github.com", "acme", "repo-a")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatalf("write .git/config: %v", err)
	}

	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/acme/repo-a"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)

	for _, src := range []string{
		"github.com/acme/repo-a/.env",
		"github.com/acme/repo-a/.git/config",
	} {
		if _, err := svc.ExportAsset(outbox, src, "out.txt", 1024, false); err == nil {
			t.Fatalf("expected ExportAsset(%q) to fail for hidden dot-prefixed source", src)
		}
	}
}
