package security

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanAliasesCollisionKeepsLexicographicallySmaller(t *testing.T) {
	seen := make(map[string]string)
	var alias, canonicalA, canonicalB string
	for i := 0; i < 200000; i++ {
		canonical := fmt.Sprintf("github.com/owner-%d/demo", i)
		candidate := WorkspaceAlias(canonical)
		if existing, ok := seen[candidate]; ok && existing != canonical {
			alias, canonicalA, canonicalB = candidate, existing, canonical
			break
		}
		seen[candidate] = canonical
	}
	if alias == "" {
		t.Fatal("failed to find a synthetic workspace alias collision")
	}

	root := t.TempDir()
	for _, canonical := range []string{canonicalA, canonicalB} {
		if err := os.MkdirAll(filepath.Join(root, filepath.FromSlash(canonical)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	guard, err := NewPathGuard(root, nil)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(old)

	aliases := guard.scanAliases()
	want := canonicalA
	if canonicalB < canonicalA {
		want = canonicalB
	}
	if got := aliases[alias]; got != want {
		t.Fatalf("expected alias %q to deterministically keep %q, got %q", alias, want, got)
	}
	logText := logs.String()
	if !strings.Contains(logText, "workspace alias collision") ||
		!strings.Contains(logText, canonicalA) ||
		!strings.Contains(logText, canonicalB) ||
		!strings.Contains(logText, alias) {
		t.Fatalf("expected collision warning with both canonical paths and alias, got: %s", logText)
	}
}
