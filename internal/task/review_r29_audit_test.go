package task

import (
	"strings"
	"testing"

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
