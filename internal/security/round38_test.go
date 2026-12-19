package security

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRound38SaveStateFileAtomicAndDurable(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "oauth_state.json")
	srv := &BuiltinOAuthServer{
		stateFile: statePath,
		refreshTokens: map[string]refreshTokenRecord{
			"hash-1": {
				ClientID:  "client-a",
				Scope:     "mcp:tools",
				ExpiresAt: time.Now().Add(time.Hour).UTC(),
			},
		},
	}

	if err := srv.saveStateFileLocked(); err != nil {
		t.Fatalf("saveStateFileLocked: %v", err)
	}
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat state file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".oauth-state-") {
			t.Fatalf("unexpected leftover temp file: %s", e.Name())
		}
	}
	if _, err := os.ReadFile(statePath); err != nil {
		t.Fatalf("read state file: %v", err)
	}
}
