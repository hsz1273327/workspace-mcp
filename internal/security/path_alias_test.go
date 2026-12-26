package security

import (
	"bytes"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestScanAliasesCollisionRejectsAmbiguousAlias(t *testing.T) {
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
	guard, err := NewPathGuard(root, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}

	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	defer slog.SetDefault(old)

	aliases, ambiguous := guard.scanAliases()
	if _, ok := aliases[alias]; ok {
		t.Fatalf("expected colliding alias %q to be excluded from unique aliases map", alias)
	}
	if _, ok := ambiguous[alias]; !ok {
		t.Fatalf("expected colliding alias %q to be recorded as ambiguous", alias)
	}
	if !guard.IsAliasAmbiguous(alias) {
		t.Fatalf("expected IsAliasAmbiguous(%q) == true", alias)
	}
	if _, err := guard.Resolve(alias); err == nil || !strings.Contains(err.Error(), "ambiguous workspace alias") {
		t.Fatalf("expected Resolve(%q) to reject ambiguous alias, got err=%v", alias, err)
	}
	// Canonical paths must still resolve unambiguously.
	if _, err := guard.Resolve(canonicalA); err != nil {
		t.Fatalf("expected canonicalA to resolve, got: %v", err)
	}
	if _, err := guard.Resolve(canonicalB); err != nil {
		t.Fatalf("expected canonicalB to resolve, got: %v", err)
	}
	logText := logs.String()
	if !strings.Contains(logText, "workspace alias collision") ||
		!strings.Contains(logText, canonicalA) ||
		!strings.Contains(logText, canonicalB) ||
		!strings.Contains(logText, alias) {
		t.Fatalf("expected collision warning with both canonical paths and alias, got: %s", logText)
	}
}
