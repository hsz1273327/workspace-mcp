package workspace

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadFile_PreservesLeadingBlankLinesAndStopsAtByteCap_R18(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Leading blank lines must be preserved verbatim.
	blankFile := filepath.Join(repoDir, "blanks.txt")
	if err := os.WriteFile(blankFile, []byte("\n\nhello\n\nworld\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)

	res, err := svc.ReadFile("github.com/acme/demo/blanks.txt", 1, 10)
	if err != nil {
		t.Fatalf("ReadFile(blanks): %v", err)
	}
	if res.Content != "\n\nhello\n\nworld" {
		t.Fatalf("expected leading blank lines preserved, got %q", res.Content)
	}
	if res.StartLine != 1 || res.EndLine != 5 || res.TotalLines != 5 {
		t.Fatalf("unexpected line metadata: %+v", res)
	}

	// 2. When a mid-range line exceeds maxReadFileBytes, later small lines must NOT be spliced in.
	bigMid := "line1\n" + strings.Repeat("A", maxReadFileBytes+100) + "\nSHOULD_NOT_BE_SPLICED\n"
	if err := os.WriteFile(filepath.Join(repoDir, "splice.txt"), []byte(bigMid), 0o644); err != nil {
		t.Fatal(err)
	}
	res2, err := svc.ReadFile("github.com/acme/demo/splice.txt", 1, 10)
	if err != nil {
		t.Fatalf("ReadFile(splice): %v", err)
	}
	if !res2.Truncated {
		t.Fatal("expected Truncated=true when mid-range line exceeds maxReadFileBytes")
	}
	if strings.Contains(res2.Content, "SHOULD_NOT_BE_SPLICED") {
		t.Fatalf("later short line was spliced past oversized line: %q", res2.Content)
	}
	if res2.Content != "line1" || res2.EndLine != 1 || res2.TotalLines != 3 {
		t.Fatalf("unexpected contiguous truncation result: %+v", res2)
	}

	// 3. Single line larger than 1 MiB (old bufio.Scanner limit) must NOT fail with token too long.
	hugeLine := strings.Repeat("M", 1200*1024) + "\n"
	if err := os.WriteFile(filepath.Join(repoDir, "minified.js"), []byte(hugeLine), 0o644); err != nil {
		t.Fatal(err)
	}
	res3, err := svc.ReadFile("github.com/acme/demo/minified.js", 1, 5)
	if err != nil {
		t.Fatalf("ReadFile(minified.js >1MiB line) should not fail: %v", err)
	}
	if !res3.Truncated || len(res3.Content) != maxReadFileBytes {
		t.Fatalf("expected truncated bounded prefix of %d bytes, got len=%d truncated=%v", maxReadFileBytes, len(res3.Content), res3.Truncated)
	}
}

func TestSearchCodeContext_RespectsCanceledContext_R18(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "a.go"), []byte("package demo\n// FINDME\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	svc := NewService(guard)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := svc.SearchCodeContext(ctx, "github.com/acme/demo", "FINDME", 10); err == nil {
		t.Fatal("expected SearchCodeContext with canceled context to return error")
	}
}
