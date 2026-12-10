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

func envToMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if k, v, ok := strings.Cut(entry, "="); ok {
			m[k] = v
		}
	}
	return m
}

func TestControlCredentialsEmptyFallback(t *testing.T) {
	cc, err := NewControlCredentials(config.CredentialsConfig{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cc != nil {
		t.Fatalf("expected nil ControlCredentials when unconfigured")
	}
}

func TestControlCredentialsMissingEnvAndSSHKeyFailClosed(t *testing.T) {
	if _, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{TokenEnv: "TEST_UNSET_GH_TOKEN_81"},
	}); err == nil || !strings.Contains(err.Error(), "TEST_UNSET_GH_TOKEN_81") {
		t.Fatalf("expected missing github token error, got %v", err)
	}

	if _, err := NewControlCredentials(config.CredentialsConfig{
		Gitea: map[string]config.GiteaCredentialsConfig{
			"corp": {URL: "https://gitea.example.com", TokenEnv: "TEST_UNSET_GITEA_TOKEN_81"},
		},
	}); err == nil || !strings.Contains(err.Error(), "TEST_UNSET_GITEA_TOKEN_81") {
		t.Fatalf("expected missing gitea token error, got %v", err)
	}

	if _, err := NewControlCredentials(config.CredentialsConfig{
		Git: config.GitCredentialsConfig{SSHKeyPath: filepath.Join(t.TempDir(), "nonexistent_key")},
	}); err == nil {
		t.Fatalf("expected missing ssh_key_path error")
	}
}

func TestControlCredentialsIsolationAskpassAndRedaction(t *testing.T) {
	dir := t.TempDir()
	sshKey := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(sshKey, []byte("dummy-key"), 0o600); err != nil {
		t.Fatalf("write ssh key: %v", err)
	}

	ghSecret := "ghp_superSecretGitHubToken12345"
	giteaSecret := "gitea_superSecretToken+Special/67890"
	t.Setenv("TEST_GH_TOK_81", ghSecret)
	t.Setenv("TEST_GITEA_TOK_81", giteaSecret)

	cc, err := NewControlCredentials(config.CredentialsConfig{
		Git: config.GitCredentialsConfig{
			UserName:                 "Workspace Bot",
			UserEmail:                "bot@example.com",
			SSHKeyPath:               sshKey,
			SSHStrictHostKeyChecking: "yes",
		},
		GitHub: config.GitHubCredentialsConfig{
			TokenEnv: "TEST_GH_TOK_81",
		},
		Gitea: map[string]config.GiteaCredentialsConfig{
			"corp": {
				URL:      "https://gitea.example.com:3000",
				TokenEnv: "TEST_GITEA_TOK_81",
				User:     "alice",
				Default:  true,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials failed: %v", err)
	}
	rtDir := cc.runtimeDir
	defer func() {
		cc.Close()
		if _, statErr := os.Stat(rtDir); !os.IsNotExist(statErr) {
			t.Errorf("expected runtimeDir %q to be removed on Close", rtDir)
		}
	}()

	// 1. Verify gh isolation & token injection
	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=/home/host-user",
		"GH_CONFIG_DIR=/home/host-user/.config/gh",
		"GITHUB_TOKEN=host-leaked-token",
	}
	ghEnv, _ := cc.PrepareCommand("gh", baseEnv, []string{"auth", "status"})
	ghMap := envToMap(ghEnv)
	if ghMap["GH_TOKEN"] != ghSecret {
		t.Fatalf("expected GH_TOKEN=%q, got %q", ghSecret, ghMap["GH_TOKEN"])
	}
	if _, hasOld := ghMap["GITHUB_TOKEN"]; hasOld {
		t.Fatalf("expected host GITHUB_TOKEN to be stripped")
	}
	if ghMap["GH_CONFIG_DIR"] == "/home/host-user/.config/gh" || ghMap["GH_CONFIG_DIR"] == "" {
		t.Fatalf("expected isolated GH_CONFIG_DIR, got %q", ghMap["GH_CONFIG_DIR"])
	}
	if ghMap["GH_PROMPT_DISABLED"] != "1" {
		t.Fatalf("expected GH_PROMPT_DISABLED=1")
	}

	// 2. Verify tea isolation & 0600 config.yml permissions
	teaEnv, _ := cc.PrepareCommand("tea", baseEnv, []string{"logins", "list"})
	teaMap := envToMap(teaEnv)
	teaCfgFile := filepath.Join(teaMap["XDG_CONFIG_HOME"], "tea", "config.yml")
	info, err := os.Stat(teaCfgFile)
	if err != nil {
		t.Fatalf("expected tea config.yml at %q: %v", teaCfgFile, err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected tea config.yml mode 0600, got %o", info.Mode().Perm())
	}
	if _, lookErr := exec.LookPath("tea"); lookErr == nil {
		cmd := exec.Command("tea", "logins", "list")
		cmd.Env = teaEnv
		out, runErr := cmd.CombinedOutput()
		if runErr != nil {
			t.Fatalf("tea logins list failed: %v\n%s", runErr, string(out))
		}
		outStr := string(out)
		if !strings.Contains(outStr, "corp") || !strings.Contains(outStr, "gitea.example.com:3000") || !strings.Contains(outStr, "alice") {
			t.Fatalf("unexpected tea logins list output:\n%s", outStr)
		}
	}

	// 3. Verify git args, isolation, SSH, and GIT_ASKPASS host scoping
	gitBase := append(baseEnv, "SSH_AUTH_SOCK=/tmp/host-ssh-agent.sock")
	gitEnv, gitArgs := cc.PrepareCommand("git", gitBase, []string{"status"})
	gitMap := envToMap(gitEnv)
	joinedArgs := strings.Join(gitArgs, " ")
	for _, want := range []string{"-c user.name=Workspace Bot", "-c user.email=bot@example.com", "-c credential.helper="} {
		if !strings.Contains(joinedArgs, want) {
			t.Fatalf("expected git args to contain %q, got %q", want, joinedArgs)
		}
	}
	if gitMap["GIT_CONFIG_GLOBAL"] != os.DevNull {
		t.Fatalf("expected GIT_CONFIG_GLOBAL=%q, got %q", os.DevNull, gitMap["GIT_CONFIG_GLOBAL"])
	}
	if _, hasAgent := gitMap["SSH_AUTH_SOCK"]; hasAgent {
		t.Fatalf("expected SSH_AUTH_SOCK to be stripped when ssh_key_path is configured")
	}
	if !strings.Contains(gitMap["GIT_SSH_COMMAND"], "IdentitiesOnly=yes") || !strings.Contains(gitMap["GIT_SSH_COMMAND"], "StrictHostKeyChecking=yes") {
		t.Fatalf("unexpected GIT_SSH_COMMAND: %q", gitMap["GIT_SSH_COMMAND"])
	}

	askpass := gitMap["GIT_ASKPASS"]
	runAskpass := func(prompt string) (string, error) {
		c := exec.Command(askpass, prompt)
		c.Env = gitEnv
		b, e := c.Output()
		return strings.TrimSpace(string(b)), e
	}
	if u, e := runAskpass("Username for 'https://github.com': "); e != nil || u != "x-access-token" {
		t.Fatalf("askpass github user: got (%q, %v)", u, e)
	}
	if p, e := runAskpass("Password for 'https://x-access-token@github.com': "); e != nil || p != ghSecret {
		t.Fatalf("askpass github pass: got (%q, %v)", p, e)
	}
	if u, e := runAskpass("Username for 'https://gitea.example.com:3000': "); e != nil || u != "alice" {
		t.Fatalf("askpass gitea user: got (%q, %v)", u, e)
	}
	if p, e := runAskpass("Password for 'https://alice@gitea.example.com:3000': "); e != nil || p != giteaSecret {
		t.Fatalf("askpass gitea pass: got (%q, %v)", p, e)
	}
	if p, e := runAskpass("Password for 'https://unconfigured.example.com': "); e == nil || p != "" {
		t.Fatalf("expected askpass to reject unconfigured host, got (%q, %v)", p, e)
	}

	// 4. Verify secret redaction
	leaked := []byte("fatal: https://x-access-token:" + ghSecret + "@github.com and " + giteaSecret)
	scrubbed := string(cc.RedactSecrets(leaked))
	if strings.Contains(scrubbed, ghSecret) || strings.Contains(scrubbed, giteaSecret) {
		t.Fatalf("secret leaked after redaction: %q", scrubbed)
	}
	if strings.Count(scrubbed, "[REDACTED]") != 2 {
		t.Fatalf("expected 2 redacted placeholders, got %q", scrubbed)
	}
}

func TestControlCredentialsEnterpriseGHHost(t *testing.T) {
	t.Setenv("TEST_GHE_TOK_81", "ghp_enterprise_token")
	cc, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{
			TokenEnv: "TEST_GHE_TOK_81",
			Host:     "ghe.corp.example.com",
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials failed: %v", err)
	}
	defer cc.Close()

	env, _ := cc.PrepareCommand("gh", []string{"PATH=" + os.Getenv("PATH")}, []string{"auth", "status"})
	m := envToMap(env)
	if m["GH_HOST"] != "ghe.corp.example.com" || m["GH_ENTERPRISE_TOKEN"] != "ghp_enterprise_token" {
		t.Fatalf("expected GHE host/token, got GH_HOST=%q GH_ENTERPRISE_TOKEN=%q", m["GH_HOST"], m["GH_ENTERPRISE_TOKEN"])
	}
	if _, hasGH := m["GH_TOKEN"]; hasGH {
		t.Fatalf("did not expect GH_TOKEN when targeting GHE host")
	}
}

func TestControlCredentialsNotLeakedToRunBashOrRunPython(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/org/demo"
	projDir := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	t.Setenv("TEST_ISOLATION_GH_TOKEN_81", "ghp_must_never_leak_to_bash")
	cc, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{TokenEnv: "TEST_ISOLATION_GH_TOKEN_81"},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials failed: %v", err)
	}

	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "devcontainer")
	outProc := security.NewOutputProcessor("", 32768, []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"})
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     15 * time.Second,
	})
	mgr.SetCredentials(cc)
	defer mgr.Shutdown()

	res, err := mgr.RunBash(context.Background(), proj, proj, `printf "GH=%s|ASKPASS=%s|RAW=%s" "${GH_TOKEN:-}" "${GIT_ASKPASS:-}" "${TEST_ISOLATION_GH_TOKEN_81:-}"`, 5*time.Second)
	if err != nil {
		t.Fatalf("RunBash failed: %v", err)
	}
	if res.Output != "GH=|ASKPASS=|RAW=" {
		t.Fatalf("credentials leaked into run_bash: %q", res.Output)
	}
}

func TestControlCredentialsGiteaInsecureAndDefaultPort(t *testing.T) {
	t.Setenv("TEST_GITEA_INSECURE_81", "gitea_tok_selfsigned")
	cc, err := NewControlCredentials(config.CredentialsConfig{
		Gitea: map[string]config.GiteaCredentialsConfig{
			"selfsigned": {
				URL:      "https://git.internal.local:443",
				TokenEnv: "TEST_GITEA_INSECURE_81",
				User:     "bot",
				Insecure: true,
			},
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials failed: %v", err)
	}
	defer cc.Close()

	gitEnv, gitArgs := cc.PrepareCommand("git", []string{"PATH=" + os.Getenv("PATH")}, []string{"fetch"})
	joined := strings.Join(gitArgs, " ")
	if !strings.Contains(joined, "-c http.https://git.internal.local:443.sslVerify=false") {
		t.Fatalf("expected scoped sslVerify=false flag, got %q", joined)
	}

	gitMap := envToMap(gitEnv)
	c := exec.Command(gitMap["GIT_ASKPASS"], "Password for 'https://git.internal.local': ")
	c.Env = gitEnv
	b, err := c.Output()
	if err != nil || strings.TrimSpace(string(b)) != "gitea_tok_selfsigned" {
		t.Fatalf("expected default :443 port normalization to match askpass host, got (%q, %v)", string(b), err)
	}
}
