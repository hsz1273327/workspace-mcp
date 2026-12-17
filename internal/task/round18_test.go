package task

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestResolveOriginHostPortMatchesNonDefaultPortGitProfile(t *testing.T) {
	repoRoot := t.TempDir()
	gitCfg := filepath.Join(repoRoot, ".git", "config")
	if err := os.MkdirAll(filepath.Dir(gitCfg), 0o755); err != nil {
		t.Fatal(err)
	}
	content := `[core]
	repositoryformatversion = 0
[remote "origin"]
	url = ssh://git@gitea.internal:2222/team/demo.git
	fetch = +refs/heads/*:refs/remotes/origin/*
`
	if err := os.WriteFile(gitCfg, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	got := resolveOriginHostPort(repoRoot)
	if got != "gitea.internal:2222" {
		t.Fatalf("expected resolveOriginHostPort=%q, got %q", "gitea.internal:2222", got)
	}

	creds, err := NewControlCredentials(config.CredentialsConfig{
		Git: config.GitCredentialsConfig{
			UserName:  "Default User",
			UserEmail: "default@example.com",
			Hosts: map[string]config.GitHostCredentialsConfig{
				"gitea.internal:2222": {
					UserName:  "Port2222 Bot",
					UserEmail: "bot2222@gitea.internal",
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials: %v", err)
	}
	defer creds.Close()

	profile := creds.resolveGitProfile(got)
	if profile.userName != "Port2222 Bot" || profile.userEmail != "bot2222@gitea.internal" {
		t.Fatalf("expected host:port profile to match, got %+v", profile)
	}
}
