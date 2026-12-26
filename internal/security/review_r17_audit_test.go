package security

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"time"
)

func TestR17BuiltinOAuthLoadStateFileHardening(t *testing.T) {
	makeOpts := func(stateFile string) BuiltinOAuthOptions {
		return BuiltinOAuthOptions{
			PublicURL:       "https://mcp.example.com",
			AdminPassword:   "S3cur3-P@ssw0rd-Long!",
			SigningSecret:   []byte("test-signing-secret-0123456789abcdef"),
			StateFile:       stateFile,
			AccessTokenTTL:  time.Hour,
			RefreshTokenTTL: 24 * time.Hour,
			Clients: []BuiltinOAuthClient{
				{
					ClientID:            "test-client",
					ClientSecret:        "test-secret",
					AllowedRedirectURIs: []string{"https://client.example.com/cb"},
				},
			},
		}
	}

	t.Run("rejects relative state_file", func(t *testing.T) {
		_, err := NewBuiltinOAuthServer(makeOpts("relative-oauth-state.json"))
		if err == nil || !strings.Contains(err.Error(), "must be an absolute path") {
			t.Fatalf("expected absolute path error, got: %v", err)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("rejects symlinked state_file", func(t *testing.T) {
			dir := t.TempDir()
			target := filepath.Join(dir, "real.json")
			if err := os.WriteFile(target, []byte(`{"refresh_tokens":{}}`), 0o600); err != nil {
				t.Fatal(err)
			}
			link := filepath.Join(dir, "oauth-state.json")
			if err := os.Symlink(target, link); err != nil {
				t.Fatal(err)
			}
			_, err := NewBuiltinOAuthServer(makeOpts(link))
			if err == nil {
				t.Fatalf("expected symlinked state_file to be rejected")
			}
		})

		t.Run("rejects symlinked parent directory", func(t *testing.T) {
			base := t.TempDir()
			realDir := filepath.Join(base, "real")
			if err := os.MkdirAll(realDir, 0o700); err != nil {
				t.Fatal(err)
			}
			linkDir := filepath.Join(base, "linkdir")
			if err := os.Symlink(realDir, linkDir); err != nil {
				t.Fatal(err)
			}
			_, err := NewBuiltinOAuthServer(makeOpts(filepath.Join(linkDir, "oauth-state.json")))
			if err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
				t.Fatalf("expected symlinked parent dir error, got: %v", err)
			}
		})

		t.Run("rejects overly permissive mode", func(t *testing.T) {
			dir := t.TempDir()
			statePath := filepath.Join(dir, "oauth-state.json")
			if err := os.WriteFile(statePath, []byte(`{"refresh_tokens":{}}`), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := NewBuiltinOAuthServer(makeOpts(statePath))
			if err == nil || !strings.Contains(err.Error(), "overly permissive mode") {
				t.Fatalf("expected overly permissive mode error, got: %v", err)
			}
		})
	}

	t.Run("accepts 0600 regular state_file", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "oauth-state.json")
		if err := os.WriteFile(statePath, []byte(`{"refresh_tokens":{}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := NewBuiltinOAuthServer(makeOpts(statePath)); err != nil {
			t.Fatalf("expected valid 0600 state_file to load, got: %v", err)
		}
	})
}

func TestR17PathGuardAliasCacheReusesAndInvalidates(t *testing.T) {
	wsRoot := t.TempDir()
	repoA := filepath.Join(wsRoot, "github.com", "org", "alpha")
	if err := os.MkdirAll(repoA, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}

	aliasA := WorkspaceAlias("github.com/org/alpha")
	got, err := guard.ResolveProject(aliasA)
	if err != nil || got != "github.com/org/alpha" {
		t.Fatalf("ResolveProject(%q) = %q, %v", aliasA, got, err)
	}
	guard.aliasMu.RLock()
	firstCache := guard.aliasCache
	guard.aliasMu.RUnlock()
	if firstCache == nil {
		t.Fatal("expected aliasCache to be populated after first lookup")
	}

	// Second lookup without filesystem changes must reuse the same cached snapshot.
	got, err = guard.ResolveProject(aliasA)
	if err != nil || got != "github.com/org/alpha" {
		t.Fatalf("second ResolveProject(%q) = %q, %v", aliasA, got, err)
	}
	guard.aliasMu.RLock()
	secondCache := guard.aliasCache
	guard.aliasMu.RUnlock()
	if secondCache != firstCache {
		t.Fatalf("expected aliasCache to be reused across unchanged lookups")
	}

	// Adding a new repo must invalidate the cache immediately (no stale miss).
	repoB := filepath.Join(wsRoot, "github.com", "org", "beta")
	if err := os.MkdirAll(repoB, 0o755); err != nil {
		t.Fatal(err)
	}
	aliasB := WorkspaceAlias("github.com/org/beta")
	got, err = guard.ResolveProject(aliasB)
	if err != nil || got != "github.com/org/beta" {
		t.Fatalf("ResolveProject(%q) after adding repoB = %q, %v", aliasB, got, err)
	}
	guard.aliasMu.RLock()
	thirdCache := guard.aliasCache
	guard.aliasMu.RUnlock()
	if thirdCache == firstCache {
		t.Fatalf("expected aliasCache to refresh after adding a repository")
	}
}
