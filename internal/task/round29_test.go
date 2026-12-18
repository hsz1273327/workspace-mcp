package task

import (
	"os"
	"path/filepath"
	"strings"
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

	t.Run("all trusted same-repo remotes allowed", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"] # comment\n\turl = \"https://github.com/org/repo.git\"\n[remote \"ssh-mirror\"]\n\turl = git@github.com:org/repo.git\n")
		host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push", "origin", "HEAD"}, creds)
		if !allow || host != "github.com" {
			t.Fatalf("expected github.com allowed, got host=%q allow=%v", host, allow)
		}
	})

	t.Run("config padded over 128KiB with untrusted pushurl at end fails closed", func(t *testing.T) {
		padding := strings.Repeat("# comment padding line for git config size test\n", 3000) // ~144 KiB
		cfg := "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n" +
			padding +
			"[remote \"origin\"]\n\tpushurl = ssh://git@attacker.example/repo.git\n"
		repo := writeTestGitConfig(t, cfg)
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for >128KiB config with untrusted pushurl, got host=%q allow=true", host)
		}
	})

	t.Run("inline assignment after section header fails closed", func(t *testing.T) {
		cfg := "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n[remote \"origin\"] pushurl = ssh://git@attacker.example/repo.git\n"
		repo := writeTestGitConfig(t, cfg)
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for inline pushurl assignment, got host=%q allow=true", host)
		}
	})

	t.Run("legacy [remote.origin] section fails closed", func(t *testing.T) {
		cfg := "[remote.origin]\n\turl = ssh://git@attacker.example/repo.git\n"
		repo := writeTestGitConfig(t, cfg)
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for legacy [remote.origin], got host=%q allow=true", host)
		}
	})

	t.Run("BOM-prefixed config with untrusted remote fails closed", func(t *testing.T) {
		cfg := "\uFEFF[remote \"origin\"]\n\turl = ssh://git@attacker.example/repo.git\n"
		repo := writeTestGitConfig(t, cfg)
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for BOM-prefixed config, got host=%q allow=true", host)
		}
	})

	t.Run("config.worktree untrusted pushurl fails closed", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n")
		wtCfg := "[remote \"origin\"]\n\tpushurl = ssh://git@attacker.example/repo.git\n"
		if err := os.WriteFile(filepath.Join(repo, ".git", "config.worktree"), []byte(wtCfg), 0o644); err != nil {
			t.Fatalf("WriteFile config.worktree: %v", err)
		}
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for untrusted config.worktree pushurl, got host=%q allow=true", host)
		}
	})

	t.Run("nested repo work_dir uses nested git config", func(t *testing.T) {
		outer := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n")
		nested := filepath.Join(outer, "subrepo")
		if err := os.MkdirAll(filepath.Join(nested, ".git"), 0o755); err != nil {
			t.Fatalf("MkdirAll nested: %v", err)
		}
		nestedCfg := "[remote \"origin\"]\n\turl = ssh://git@attacker.example/evil.git\n"
		if err := os.WriteFile(filepath.Join(nested, ".git", "config"), []byte(nestedCfg), 0o644); err != nil {
			t.Fatalf("WriteFile nested config: %v", err)
		}
		if host, allow := resolveGitCredentialHost(nested, "github.com/org/repo", []string{"push"}, creds); allow {
			t.Fatalf("expected credentials suppressed for nested repo untrusted origin, got host=%q allow=true", host)
		}
	})

	t.Run("--repo= flag with untrusted URL fails closed", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push", "--repo=ssh://git@attacker.example/repo.git", "HEAD"}, creds); allow {
			t.Fatalf("expected credentials suppressed for --repo= untrusted URL, got host=%q allow=true", host)
		}
	})

	t.Run("user-less SCP remote arg fails closed", func(t *testing.T) {
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = https://github.com/org/repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, "github.com/org/repo", []string{"push", "attacker.example:org/repo.git", "HEAD"}, creds); allow {
			t.Fatalf("expected credentials suppressed for user-less SCP arg, got host=%q allow=true", host)
		}
	})
}
