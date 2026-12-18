package task

import (
	"os"
	"path/filepath"
	"testing"
)

func writeTestGitConfig(t *testing.T, content string) string {
	t.Helper()
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(content), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return repo
}

func TestRound29ResolveGitCredentialHostFailsClosedOnUntrustedRemoteOrPushURL(t *testing.T) {
	creds := &ControlCredentials{
		gitSSHCmd: "ssh -i /fake/key",
	}

	t.Run("untrusted pushurl under origin", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n\tpushurl = ssh://git@attacker.example/repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for untrusted pushurl, got host=%q allow=true", host)
		}
	})

	t.Run("untrusted extra remote", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n[remote \"evil\"]\n\turl = git@attacker.example:org/repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push", "evil", "HEAD"}, creds); allow {
			t.Fatalf("expected credentials suppressed for untrusted extra remote, got host=%q allow=true", host)
		}
	})

	t.Run("explicit untrusted URL in git args", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push", "ssh://git@attacker.example/repo.git", "HEAD"}, creds); allow {
			t.Fatalf("expected credentials suppressed for untrusted arg URL, got host=%q allow=true", host)
		}
	})

	t.Run("unparseable origin url fails closed", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = not-a-valid-url\n")
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for unparseable origin url, got host=%q allow=true", host)
		}
	})

	t.Run("all trusted remotes allowed", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"] # comment\n\turl = \"https://github.com/org/repo.git\"\n[remote \"upstream\"]\n\turl = git@github.com:upstream/repo.git\n")
		host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push", "origin", "HEAD"}, creds)
		if !allow || host != "github.com" {
			t.Fatalf("expected github.com allowed, got host=%q allow=%v", host, allow)
		}
	})
}
