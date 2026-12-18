package task

import (
	"errors"
	"testing"
)

func TestRound34_GHRepoPositionalAndAPIScoping(t *testing.T) {
	project := "github.com/org/allowed-repo"

	blocked := []struct {
		cli  string
		args []string
	}{
		{"gh", []string{"repo", "delete", "other-org/other-repo", "--yes"}},
		{"gh", []string{"repo", "delete", "other-repo", "--yes"}},
		{"gh", []string{"repo", "edit", "other-org/other-repo", "--description", "pwned"}},
		{"gh", []string{"repo", "archive", "github.com/other-org/other-repo", "--yes"}},
		{"gh", []string{"repo", "view", "https://github.com/other-org/other-repo.git"}},
		{"gh", []string{"repo", "clone", "other-org/other-repo"}},
		{"gh", []string{"repo", "list", "other-org"}},
		{"gh", []string{"api", "graphql", "-f", "query=mutation { deleteRepository }"}},
		{"gh", []string{"api", "/graphql", "-f", "query={ viewer { login } }"}},
		{"gh", []string{"api", "orgs/other-org/repos"}},
		{"gh", []string{"api", "users/other-user/repos"}},
		{"gh", []string{"api", "https://api.github.com/repos/other-org/other-repo/issues"}},
		{"gh", []string{"api", "repos/org/allowed-repo/../../other-org/other-repo/issues"}},
		{"gh", []string{"api", "repos/org"}},
		{"tea", []string{"repos", "delete", "other-org/other-repo"}},
	}
	for _, tc := range blocked {
		if err := validateControlCLIRepoScope(tc.cli, project, "", tc.args, nil); err == nil {
			t.Errorf("expected %s %v to be blocked for project %s, got nil", tc.cli, tc.args, project)
		}
	}

	allowed := []struct {
		cli  string
		args []string
	}{
		{"gh", []string{"repo", "view"}},
		{"gh", []string{"repo", "view", "org/allowed-repo"}},
		{"gh", []string{"repo", "view", "github.com/org/allowed-repo"}},
		{"gh", []string{"repo", "edit", "--description", "updated"}},
		{"gh", []string{"repo", "list", "org"}},
		{"gh", []string{"api", "repos/org/allowed-repo/issues", "-X", "POST", "-f", "title=ok"}},
		{"gh", []string{"api", "repos/org/allowed-repo/milestones?state=open&per_page=10"}},
		{"gh", []string{"api", "repos/{owner}/{repo}/issues"}},
		{"gh", []string{"api", "repos/:owner/:repo/pulls"}},
	}
	for _, tc := range allowed {
		if err := validateControlCLIRepoScope(tc.cli, project, "", tc.args, nil); err != nil {
			t.Errorf("expected %s %v to be allowed for project %s, got: %v", tc.cli, tc.args, project, err)
		}
	}
}

func TestRound34_GitConfiguredRemoteAndPlaintextHTTPScoping(t *testing.T) {
	project := "github.com/org/allowed-repo"
	creds := &ControlCredentials{
		gitSSHCmd: "ssh -i /fake/key",
	}

	t.Run("configured extra remote on same trusted host fails closed", func(t *testing.T) {
		repo := writeTestGitConfig(t,
			"[remote \"origin\"]\n\turl = https://github.com/org/allowed-repo.git\n"+
				"[remote \"evil\"]\n\turl = https://github.com/other-org/other-repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, project, []string{"push", "evil", "main"}, creds); allow {
			t.Fatalf("expected credentials suppressed for cross-repo remote on same host, got host=%q allow=true", host)
		}
		if err := validateControlCLIRepoScope("git", project, repo, []string{"push", "evil", "main"}, creds); err == nil {
			t.Fatalf("expected validateControlCLIRepoScope to block git push to cross-repo configured remote")
		}
		// Local-only git commands still pass repo scope (while credentials remain suppressed).
		if err := validateControlCLIRepoScope("git", project, repo, []string{"status"}, creds); err != nil {
			t.Fatalf("expected local git status to remain allowed, got: %v", err)
		}
	})

	t.Run("plaintext http URL rejected for non-insecure host", func(t *testing.T) {
		if err := validateControlCLIRepoScope("git", project, "", []string{"push", "http://github.com/org/allowed-repo.git", "HEAD"}, creds); err == nil {
			t.Fatalf("expected plaintext http:// URL to be rejected for github.com when not in insecureHosts")
		}
		repo := writeTestGitConfig(t, "[remote \"origin\"]\n\turl = http://github.com/org/allowed-repo.git\n")
		if host, allow := resolveGitCredentialHost(repo, project, []string{"push", "origin", "HEAD"}, creds); allow {
			t.Fatalf("expected credentials suppressed for plaintext http:// github.com remote, got host=%q allow=true", host)
		}
	})

	t.Run("plaintext http URL allowed when host is configured insecure", func(t *testing.T) {
		insecureCreds := &ControlCredentials{
			insecureHosts: []string{"gitea.internal:3000"},
		}
		if err := validateControlCLIRepoScope("git", "gitea.internal:3000/org/repo", "", []string{"push", "http://gitea.internal:3000/org/repo.git", "HEAD"}, insecureCreds); err != nil {
			t.Fatalf("expected configured insecure host http:// URL to be allowed, got: %v", err)
		}
	})

	t.Run("plaintext http URL allowed for loopback project host", func(t *testing.T) {
		if err := validateControlCLIRepoScope("git", "127.0.0.1:3000/org/repo", "", []string{"fetch", "http://127.0.0.1:3000/org/repo.git"}, nil); err != nil {
			t.Fatalf("expected loopback http:// URL to be allowed for loopback project, got: %v", err)
		}
	})
}

func TestRound34_TailBGAuthorizedChecksBeforeReading(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	defer mgr.Shutdown()

	buf := newLockedBuffer(4096, nil)
	_, _ = buf.Write([]byte("secret-output-from-other-project"))
	mgr.mu.Lock()
	mgr.tasks["bg-secret"] = &bgTask{
		info: BGTaskInfo{
			ID:      "bg-secret",
			Project: "github.com/org/other-repo",
			Status:  BGStatusCompleted,
		},
		buf: buf,
	}
	mgr.mu.Unlock()

	deniedErr := errors.New("denied")
	var seenProject string
	res, err := mgr.TailBGAuthorized("bg-secret", 1024, func(project string) error {
		seenProject = project
		return deniedErr
	})
	if !errors.Is(err, deniedErr) {
		t.Fatalf("expected deniedErr, got res=%+v err=%v", res, err)
	}
	if res != nil {
		t.Fatalf("expected nil result on authorization failure, got %+v", res)
	}
	if seenProject != "github.com/org/other-repo" {
		t.Fatalf("expected authorize callback to receive owning project, got %q", seenProject)
	}

	// Authorized caller succeeds and receives output.
	okRes, err := mgr.TailBGAuthorized("bg-secret", 1024, func(project string) error {
		return nil
	})
	if err != nil {
		t.Fatalf("expected authorized TailBGAuthorized to succeed, got %v", err)
	}
	if okRes.Output != "secret-output-from-other-project" {
		t.Fatalf("unexpected output: %q", okRes.Output)
	}
}
