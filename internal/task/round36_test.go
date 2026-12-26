package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestPrepareGitScopesHTTPSCredsToTargetHost(t *testing.T) {
	t.Setenv("TEST_R36_GH_TOKEN", "ghp_r36_secret_token")
	t.Setenv("TEST_R36_GITEA_TOKEN", "gitea_r36_secret_token")

	cc, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{
			TokenEnv: "TEST_R36_GH_TOKEN",
			Host:     "github.com",
		},
		Gitea: map[string]config.GiteaCredentialsConfig{
			"corp": {
				URL:      "https://gitea.internal:3000",
				TokenEnv: "TEST_R36_GITEA_TOKEN",
				User:     "bot",
				Default:  true,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials: %v", err)
	}
	defer cc.Close()

	envMap := func(env []string) map[string]string {
		m := make(map[string]string, len(env))
		for _, kv := range env {
			if k, v, ok := strings.Cut(kv, "="); ok {
				m[k] = v
			}
		}
		return m
	}

	// 1. github.com must receive ONLY github.com HTTPS credentials, never gitea.internal.
	ghEnv, _ := cc.PrepareCommandForHost("git", "github.com", nil, []string{"fetch"})
	ghM := envMap(ghEnv)
	if ghM["WORKSPACE_MCP_GIT_CRED_COUNT"] != "1" || ghM["WORKSPACE_MCP_GIT_CRED_0_HOST"] != "github.com" {
		t.Fatalf("expected only github.com cred, got count=%q host0=%q", ghM["WORKSPACE_MCP_GIT_CRED_COUNT"], ghM["WORKSPACE_MCP_GIT_CRED_0_HOST"])
	}
	for _, kv := range ghEnv {
		if strings.Contains(kv, "gitea_r36_secret_token") || strings.Contains(kv, "gitea.internal") {
			t.Fatalf("github.com git env leaked gitea credential: %q", kv)
		}
	}

	// 2. gitea.internal must receive ONLY gitea.internal:3000 HTTPS credentials, never github.com.
	gtEnv, _ := cc.PrepareCommandForHost("git", "gitea.internal", nil, []string{"fetch"})
	gtM := envMap(gtEnv)
	if gtM["WORKSPACE_MCP_GIT_CRED_COUNT"] != "1" || gtM["WORKSPACE_MCP_GIT_CRED_0_HOST"] != "gitea.internal:3000" {
		t.Fatalf("expected only gitea.internal:3000 cred, got count=%q host0=%q", gtM["WORKSPACE_MCP_GIT_CRED_COUNT"], gtM["WORKSPACE_MCP_GIT_CRED_0_HOST"])
	}
	for _, kv := range gtEnv {
		if strings.Contains(kv, "ghp_r36_secret_token") || strings.Contains(kv, "github.com") {
			t.Fatalf("gitea.internal git env leaked github credential: %q", kv)
		}
	}

	// 3. Unknown host must receive NO GIT_ASKPASS and NO WORKSPACE_MCP_GIT_CRED_* entries.
	unkEnv, _ := cc.PrepareCommandForHost("git", "unknown.example.com", []string{"WORKSPACE_MCP_GIT_CRED_0_TOKEN=stale"}, []string{"fetch"})
	unkM := envMap(unkEnv)
	if _, hasAskpass := unkM["GIT_ASKPASS"]; hasAskpass {
		t.Fatalf("unknown host must not receive GIT_ASKPASS")
	}
	for _, kv := range unkEnv {
		if strings.HasPrefix(kv, "WORKSPACE_MCP_GIT_CRED_") {
			t.Fatalf("unknown host must not receive WORKSPACE_MCP_GIT_CRED_* env: %q", kv)
		}
	}
}

func TestValidateGitRemotesForProjectRejectsTamperedRemote(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("init")
	run("remote", "add", "origin", "https://github.com/org/other-private-repo.git")

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), nil, Limits{})

	if err := mgr.ValidateGitRemotesForProject(repoDir, "github.com/org/repo"); err == nil {
		t.Fatalf("expected tampered origin remote pointing to another repo to be rejected")
	}
}

func TestWorkflowPRCreateEnforcesGateOnExplicitHead(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	run("init")
	run("checkout", "-b", "doc/readme-update")
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("# test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "docs: init")

	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	cp := DefaultControlCLIPolicy()
	cp.ForgeWorkflow = ForgeWorkflowPolicy{
		PRGateEnabled:  true,
		ExemptPrefixes: []string{"doc/"},
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), security.NewOutputProcessor(t.TempDir(), 16384, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     20 * time.Second,
		MaxBGTasks:         4,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		ControlCLI:         cp,
	})

	// Local checkout is on exempt branch doc/readme-update, but explicit req.Head is non-exempt
	// feature/bypass with no issue reference -> must be rejected by PR gate.
	_, err = mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:   "pr_create",
		WorkDir:  "github.com/org/repo",
		Platform: ForgePlatformGitHub,
		Title:    "feat: bypass attempt",
		Body:     "No issue link here",
		Head:     "feature/bypass",
		Base:     "main",
	})
	if err == nil {
		t.Fatalf("expected pr_create with non-exempt explicit req.Head and no issue link to fail PR gate")
	}
	if !strings.Contains(err.Error(), "must link an issue") {
		t.Fatalf("expected PR gate rejection error, got: %v", err)
	}
}
