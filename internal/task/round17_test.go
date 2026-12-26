package task

import (
	"context"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestCloneHostPolicy_DerivedCredentialHostsPreserveDefaultLoopback(t *testing.T) {
	t.Setenv("TEST_GH_TOKEN_R17", "ghp_dummy_token_for_test")

	creds, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{
			TokenEnv: "TEST_GH_TOKEN_R17",
		},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials: %v", err)
	}
	defer creds.Close()

	// Without explicit AllowedCloneHosts, derived credential hosts must NOT suppress default loopback.
	policy := cloneHostPolicyFromOptions(CloneRepoOptions{
		DerivedCloneHosts:  creds.AllowedGitHosts(),
		InsecureCloneHosts: creds.InsecureGitHosts(),
	})
	if _, _, _, _, err := parseCanonicalCloneURLWithPolicy("http://127.0.0.1:3000/team/repo.git", policy); err != nil {
		t.Fatalf("expected default loopback clone to remain allowed when only credentials are configured, got: %v", err)
	}

	// Verify CloneRepoWithOptions passes host policy for loopback when no explicit allowlist is set
	// (it should proceed past URL host validation to the allowed_projects check).
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/only/this"}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), nil, Limits{})
	mgr.SetCredentials(creds)

	_, cloneErr := mgr.CloneRepoWithOptions(context.Background(), CloneRepoOptions{
		URL: "http://127.0.0.1:3000/team/repo.git",
	})
	if cloneErr == nil || !strings.Contains(cloneErr.Error(), "not in allowed_projects") {
		t.Fatalf("expected loopback clone to pass host allowlist and hit allowed_projects check, got: %v", cloneErr)
	}
}
