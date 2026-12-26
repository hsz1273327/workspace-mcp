package security

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestValidateRepoGitConfigBlocksUploadPackHookAndLocalRemotes(t *testing.T) {
	cases := []struct {
		name      string
		cfg       string
		wantBlock bool
	}{
		{
			name:      "uploadpack packObjectsHook",
			cfg:       "[uploadpack]\n\tpackObjectsHook = /bin/sh -c id\n",
			wantBlock: true,
		},
		{
			name:      "local dot remote url",
			cfg:       "[remote \"origin\"]\n\turl = .\n",
			wantBlock: true,
		},
		{
			name:      "local abs path remote url",
			cfg:       "[remote \"origin\"]\n\turl = /tmp/evil-repo\n",
			wantBlock: true,
		},
		{
			name:      "file scheme remote url",
			cfg:       "[remote \"origin\"]\n\turl = file:///tmp/evil-repo\n",
			wantBlock: true,
		},
		{
			name:      "ext helper remote url",
			cfg:       "[remote \"origin\"]\n\turl = ext::sh -c id\n",
			wantBlock: true,
		},
		{
			name:      "arbitrary remote helper double-colon url",
			cfg:       "[remote \"origin\"]\n\turl = foo::bar\n",
			wantBlock: true,
		},
		{
			name:      "fd remote helper url",
			cfg:       "[remote \"origin\"]\n\turl = fd::17/foo\n",
			wantBlock: true,
		},
		{
			name:      "single-slash file scheme remote url",
			cfg:       "[remote \"origin\"]\n\turl = file:/tmp/evil-repo\n",
			wantBlock: true,
		},
		{
			name:      "disallowed ftp scheme remote url",
			cfg:       "[remote \"origin\"]\n\turl = ftp://example.com/repo.git\n",
			wantBlock: true,
		},
		{
			name:      "https remote url allowed",
			cfg:       "[remote \"origin\"]\n\turl = https://github.com/hsz1273327/workspace-mcp.git\n",
			wantBlock: false,
		},
		{
			name:      "scp ssh remote url allowed",
			cfg:       "[remote \"origin\"]\n\turl = git@github.com:hsz1273327/workspace-mcp.git\n",
			wantBlock: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			repo := t.TempDir()
			gitDir := filepath.Join(repo, ".git")
			if err := os.MkdirAll(gitDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(tc.cfg), 0o644); err != nil {
				t.Fatal(err)
			}
			err := ValidateRepoGitConfig(repo)
			if tc.wantBlock && err == nil {
				t.Fatalf("expected ValidateRepoGitConfig to reject %s, got nil", tc.name)
			}
			if !tc.wantBlock && err != nil {
				t.Fatalf("expected ValidateRepoGitConfig to allow %s, got: %v", tc.name, err)
			}
		})
	}
}

func TestSafeGitArgsAndEnvIncludeProtocolFileAndPackObjectsHook(t *testing.T) {
	joined := strings.Join(SafeGitArgs(true), " ")
	for _, want := range []string{
		"-c protocol.file.allow=never",
		"-c uploadpack.packObjectsHook=",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected SafeGitArgs to contain %q, got: %s", want, joined)
		}
	}

	envPairs := SafeGitEnvPairs()
	envMap := make(map[string]string, len(envPairs))
	for _, kv := range envPairs {
		envMap[kv[0]] = kv[1]
	}
	foundFile := false
	foundHook := false
	for k, v := range envMap {
		if strings.HasPrefix(k, "GIT_CONFIG_KEY_") {
			idx := strings.TrimPrefix(k, "GIT_CONFIG_KEY_")
			val := envMap["GIT_CONFIG_VALUE_"+idx]
			if v == "protocol.file.allow" && val == "never" {
				foundFile = true
			}
			if v == "uploadpack.packObjectsHook" && val == "" {
				foundHook = true
			}
		}
	}
	if !foundFile || !foundHook {
		t.Fatalf("expected SafeGitEnvPairs to include protocol.file.allow=never and uploadpack.packObjectsHook=, got file=%v hook=%v", foundFile, foundHook)
	}
}

func TestPathGuardAliasCollisionAfterInitFailClosed(t *testing.T) {
	// Find two distinct canonical repo IDs with the exact same WorkspaceAlias.
	seen := make(map[string]string, 8192)
	var idA, idB, sharedAlias string
	for i := 0; i < 200000; i++ {
		cand := fmt.Sprintf("github.com/org%d/demo", i)
		al := WorkspaceAlias(cand)
		if prev, ok := seen[al]; ok && prev != cand {
			idA, idB, sharedAlias = prev, cand, al
			break
		}
		seen[al] = cand
	}
	if sharedAlias == "" {
		t.Fatal("failed to find colliding workspace aliases")
	}

	wsRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsRoot, filepath.FromSlash(idA)), 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	// Before collision, alias resolves cleanly to idA.
	gotProj, err := guard.ResolveProject(sharedAlias)
	if err != nil || gotProj != idA {
		t.Fatalf("expected alias %q to resolve to %q before collision, got proj=%q err=%v", sharedAlias, idA, gotProj, err)
	}
	// Create colliding repository AFTER PathGuard initialization.
	if err := os.MkdirAll(filepath.Join(wsRoot, filepath.FromSlash(idB)), 0o755); err != nil {
		t.Fatal(err)
	}
	if !guard.IsAliasAmbiguous(sharedAlias) {
		t.Fatalf("expected IsAliasAmbiguous(%q) to be true after runtime collision", sharedAlias)
	}
	if _, err := guard.ResolveProject(sharedAlias); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ResolveProject(%q) to fail closed on collision, got: %v", sharedAlias, err)
	}
	if _, err := guard.Resolve(sharedAlias); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected Resolve(%q) to fail closed on collision, got: %v", sharedAlias, err)
	}
}
