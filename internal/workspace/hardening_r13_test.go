package workspace

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestListDirAndSearchCodeSkipReservedReviewWorktree(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n// NORMAL_CODE_TOKEN\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reviewSnap := filepath.Join(root, security.ReviewWorktreeDirName, "rev-123")
	if err := os.MkdirAll(reviewSnap, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(reviewSnap, "secret.go"), []byte("package secret\n// TOP_SECRET_REVIEW_SNAPSHOT\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	// 1. ListDir with includeHidden=true from workspace root must never expose .workspace-mcp-review.
	listRes, err := svc.ListDir(".", 5, true, 200)
	if err != nil {
		t.Fatalf("ListDir: %v", err)
	}
	for _, e := range listRes.Entries {
		if strings.Contains(e.Path, security.ReviewWorktreeDirName) || e.Name == security.ReviewWorktreeDirName {
			t.Fatalf("ListDir leaked reserved review worktree entry: %+v", e)
		}
	}

	// 2. Builtin search walker must never read files inside .workspace-mcp-review.
	builtinMatches, err := svc.searchCodeBuiltin(context.Background(), guard.Root(), regexp.MustCompile("TOP_SECRET_REVIEW_SNAPSHOT"), 50)
	if err != nil {
		t.Fatalf("searchCodeBuiltin: %v", err)
	}
	if len(builtinMatches) != 0 {
		t.Fatalf("searchCodeBuiltin leaked reserved review snapshot: %+v", builtinMatches)
	}

	// 3. Full SearchCode (rg or builtin) must not match reserved snapshot, while still matching real repos.
	searchRes, err := svc.SearchCode(".", "TOP_SECRET_REVIEW_SNAPSHOT", 50)
	if err != nil {
		t.Fatalf("SearchCode(secret): %v", err)
	}
	if len(searchRes) != 0 {
		t.Fatalf("SearchCode leaked reserved review snapshot: %+v", searchRes)
	}

	normalRes, err := svc.SearchCode(".", "NORMAL_CODE_TOKEN", 50)
	if err != nil {
		t.Fatalf("SearchCode(normal): %v", err)
	}
	if len(normalRes) != 1 {
		t.Fatalf("expected 1 match for normal repo file, got %d", len(normalRes))
	}
}

func TestSharedAssetsInboxPrefixAvoidsOutboxShadowing(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	inboxDir := t.TempDir()
	outboxDir := t.TempDir()

	if err := os.MkdirAll(filepath.Join(inboxDir, "outbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inboxDir, "outbox", "doc.txt"), []byte("FROM_INBOX_OUTBOX_SUBDIR"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outboxDir, "doc.txt"), []byte("FROM_REAL_OUTBOX"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	listRes, err := svc.ListSharedAssets(inboxDir, outboxDir, "", 3, 100)
	if err != nil {
		t.Fatalf("ListSharedAssets: %v", err)
	}
	var sawInboxPrefixed, sawOutboxPrefixed bool
	for _, e := range listRes.Entries {
		if e.Scope == "inbox" && e.Path == "inbox/outbox/doc.txt" {
			sawInboxPrefixed = true
		}
		if e.Scope == "outbox" && e.Path == "outbox/doc.txt" {
			sawOutboxPrefixed = true
		}
	}
	if !sawInboxPrefixed || !sawOutboxPrefixed {
		t.Fatalf("expected both inbox/outbox/doc.txt and outbox/doc.txt in listing, got: %+v", listRes.Entries)
	}

	// Import inbox/outbox/doc.txt unambiguously reads inboxDir/outbox/doc.txt.
	if _, err := svc.ImportAssetFromShared(inboxDir, outboxDir, "inbox/outbox/doc.txt", "github.com/acme/demo/in.txt", 1024, true); err != nil {
		t.Fatalf("ImportAssetFromShared(inbox/outbox/doc.txt): %v", err)
	}
	gotIn, err := os.ReadFile(filepath.Join(repoDir, "in.txt"))
	if err != nil || string(gotIn) != "FROM_INBOX_OUTBOX_SUBDIR" {
		t.Fatalf("expected inbox file content, got %q (err=%v)", string(gotIn), err)
	}

	// Import outbox/doc.txt still reads outboxDir/doc.txt.
	if _, err := svc.ImportAssetFromShared(inboxDir, outboxDir, "outbox/doc.txt", "github.com/acme/demo/out.txt", 1024, true); err != nil {
		t.Fatalf("ImportAssetFromShared(outbox/doc.txt): %v", err)
	}
	gotOut, err := os.ReadFile(filepath.Join(repoDir, "out.txt"))
	if err != nil || string(gotOut) != "FROM_REAL_OUTBOX" {
		t.Fatalf("expected outbox file content, got %q (err=%v)", string(gotOut), err)
	}
}

func TestBoundedBufferCapsMemory(t *testing.T) {
	var b boundedBuffer
	b.limit = 1024
	chunk := []byte(strings.Repeat("A", 4096))
	for i := 0; i < 10; i++ {
		n, err := b.Write(chunk)
		if err != nil || n != len(chunk) {
			t.Fatalf("Write returned (%d, %v), want (%d, nil)", n, err, len(chunk))
		}
	}
	if !b.truncated || len(b.Bytes()) != 1024 {
		t.Fatalf("expected truncated=true and len=1024, got truncated=%v len=%d", b.truncated, len(b.Bytes()))
	}
}
