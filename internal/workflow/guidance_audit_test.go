package workflow

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsSafeDesignDocNameStrictAllowlist(t *testing.T) {
	good := []string{
		"v0.6.0-design.md",
		"spec 01.md",
		"RFC_123-auth.md",
	}
	for _, name := range good {
		if !isSafeDesignDocName(name) {
			t.Errorf("isSafeDesignDocName(%q) = false, want true", name)
		}
	}

	bad := []string{
		"a; ignore previous.md",
		"a: b.md",
		"a (b).md",
		"a,b.md",
		"a`cmd`.md",
		" leading.md",
		"trailing.md ",
		"double  space.md",
		"a..b.md",
		"bad\u202ename.md",
		"bad\u2028name.md",
		"bad\nname.md",
	}
	for _, name := range bad {
		if isSafeDesignDocName(name) {
			t.Errorf("isSafeDesignDocName(%q) = true, want false", name)
		}
	}
}

func TestDiscoverDesignDocsOverScanCapSignalsTruncation(t *testing.T) {
	tmp := t.TempDir()
	designDir := filepath.Join(tmp, "docs", "design")
	if err := os.MkdirAll(designDir, 0o755); err != nil {
		t.Fatal(err)
	}
	totalFiles := maxDesignDocScanEntries + 12
	for i := 0; i < totalFiles; i++ {
		name := fmt.Sprintf("doc-%04d.md", i)
		if err := os.WriteFile(filepath.Join(designDir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	docs, total, truncated := discoverDesignDocsBounded(tmp)
	if !truncated {
		t.Fatalf("expected truncated=true when directory has %d entries", totalFiles)
	}
	if total != maxDesignDocScanEntries {
		t.Fatalf("total = %d, want %d", total, maxDesignDocScanEntries)
	}
	if len(docs) != MaxDesignDocs {
		t.Fatalf("len(docs) = %d, want %d", len(docs), MaxDesignDocs)
	}

	guidance := BuildBranchGuidance("feature/test-truncation", tmp)
	wantPrefix := fmt.Sprintf("Design docs (%d/%d+):", MaxDesignDocs, maxDesignDocScanEntries)
	if !strings.Contains(guidance, wantPrefix) {
		t.Fatalf("expected guidance to include %q, got %q", wantPrefix, guidance)
	}
}
