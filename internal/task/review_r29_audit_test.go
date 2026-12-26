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
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestFilteredDockerEnvStripsSecretsR29(t *testing.T) {
	t.Setenv("DOCKER_AUTH_CONFIG", `{"auths":{}}`)
	t.Setenv("R29_SECRET_API_TOKEN", "super-secret-token")
	t.Setenv("R29_SAFE_FLAG", "visible")

	out := security.NewOutputProcessor("", 0, []string{"R29_SECRET_API_TOKEN"})
	env := filteredDockerEnv(out)
	joined := strings.Join(env, "\n")
	if strings.Contains(joined, "super-secret-token") || strings.Contains(joined, "DOCKER_AUTH_CONFIG=") {
		t.Fatalf("expected secrets to be stripped from docker env, got: %s", joined)
	}
	if !strings.Contains(joined, "R29_SAFE_FLAG=visible") {
		t.Fatalf("expected non-secret env var to remain in docker env")
	}

	// Nil fallback must still strip standard secret keywords and DOCKER_AUTH_CONFIG.
	nilJoined := strings.Join(filteredDockerEnv(nil), "\n")
	if strings.Contains(nilJoined, "super-secret-token") || strings.Contains(nilJoined, "DOCKER_AUTH_CONFIG=") {
		t.Fatalf("expected nil fallback to strip secrets from docker env, got: %s", nilJoined)
	}
}

func TestVerifyCheckpointEvidenceDocsIgnoresProjectBranchGatesR29(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/example/r29-docs-override"
	repo := filepath.Join(wsRoot, proj)
	if err := os.MkdirAll(filepath.Join(repo, "internal", "mcp"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "api.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatalf("write api.go: %v", err)
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "chore: init")

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	disabled := false
	enforceDocOnly := true
	mgr := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{DefaultSyncTimeout: 10 * time.Second})
	mgr.controlPolicy = compileControlCLIPolicy(ControlCLIPolicy{
		GitCommitPolicy: GitCommitPolicy{
			Enabled:               true,
			AllowedBranchPrefixes: []string{"feat/"},
			EnforceDocBranchOnly:  &enforceDocOnly,
			Projects: map[string]GitCommitProjectPolicy{
				proj: {
					Enabled:               &disabled,
					AllowedBranchPrefixes: []string{"blocked/"},
					EnforceDocBranchOnly:  &enforceDocOnly,
					PublicSurfaceGlobs:    []string{"internal/mcp/*.go"},
					DocGlobs:              []string{"README.md"},
					DocsReviewedTrailer:   "Docs-Reviewed: no-change",
				},
			},
		},
	})

	// Staged public-surface edit without docs/trailer must still be blocked despite project Enabled=false,
	// and must report the docs trailer error rather than a branch-prefix/doc-branch gate error.
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "api.go"), []byte("package mcp\n// v2\n"), 0o644); err != nil {
		t.Fatalf("modify api.go: %v", err)
	}
	runGit("add", "internal/mcp/api.go")
	if _, _, err := mgr.verifyCheckpointEvidence(context.Background(), proj, repo, repo, "docs", "", "", EvidenceSourceControlPlane); err == nil || !strings.Contains(err.Error(), "Docs-Reviewed: no-change") {
		t.Fatalf("expected staged public-surface edit to fail docs trailer check (not branch gate or bypass), got: %v", err)
	}
}
