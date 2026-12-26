package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadFileTruncatesOversizedUTF8LineAtRuneBoundary(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "utf8-demo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	// Build a single line of 3-byte UTF-8 runes exceeding maxReadFileBytes (512 KiB)
	// where maxReadFileBytes % 3 != 0 (524288 % 3 == 2), which would split a rune if sliced raw.
	bigLine := strings.Repeat("中", (maxReadFileBytes/3)+100)
	filePath := filepath.Join(repo, "utf8.txt")
	if err := os.WriteFile(filePath, []byte(bigLine), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	res, err := svc.ReadFile("github.com/org/utf8-demo/utf8.txt", 1, 10)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !res.Truncated {
		t.Fatal("expected Truncated=true for oversized single UTF-8 line")
	}
	if !utf8.ValidString(res.Content) {
		t.Fatalf("expected UTF-8 valid truncated content (len=%d), got invalid UTF-8 suffix", len(res.Content))
	}
	if len(res.Content) == 0 || len(res.Content) > maxReadFileBytes {
		t.Fatalf("unexpected truncated content length %d (max %d)", len(res.Content), maxReadFileBytes)
	}
}

func TestImportAssetRejectsHiddenAndGitDestinations(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "asset-dest")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	inbox := t.TempDir()
	if err := os.WriteFile(filepath.Join(inbox, "logo.png"), []byte("pngdata"), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	for _, badDest := range []string{
		"github.com/org/asset-dest/.git/config",
		"github.com/org/asset-dest/.env",
		"github.com/org/asset-dest/.github/workflows/ci.yml",
	} {
		if _, err := svc.ImportAsset(inbox, "logo.png", badDest, 1024, true); err == nil {
			t.Fatalf("expected ImportAsset to reject hidden/git destination %q", badDest)
		}
	}
	if _, err := svc.ImportAsset(inbox, "logo.png", "github.com/org/asset-dest/assets/logo.png", 1024, false); err != nil {
		t.Fatalf("expected normal destination to succeed, got %v", err)
	}
}
