package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunServerCleansUpCredentialsDirOnStartupFailure(t *testing.T) {
	const giteaTokEnv = "TEST_R12_MAIN_GITEA_TOKEN"
	const missingReviewTokEnv = "TEST_R12_MAIN_MISSING_REVIEW_TOKEN"

	t.Setenv(giteaTokEnv, "gitea-super-secret-token-for-r12-test")
	_ = os.Unsetenv(missingReviewTokEnv)

	wsRoot := t.TempDir()
	logDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	// Configure valid control-plane Gitea credentials (so NewControlCredentials creates
	// a /tmp/workspace-mcp-cred-* runtime directory) and an intentionally missing
	// review_http bearer token env var so startup fails later in NewHTTPHandler.
	cfgYAML := fmt.Sprintf(`server:
  listen_addr: "127.0.0.1:0"
workspace:
  root: %q
logging:
  level: "error"
  task_log_dir: %q
auth:
  local_dev_bypass: true
credentials:
  gitea:
    testgitea:
      url: "https://gitea.example.test"
      token_env: %q
sideload:
  subagent:
    enabled: true
    runtime: "direct"
    review_http:
      enabled: true
      path: "/v1/review"
      bearer_token_env: %q
`, wsRoot, logDir, giteaTokEnv, missingReviewTokEnv)

	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	pattern := filepath.Join(os.TempDir(), "workspace-mcp-cred-*")
	before, _ := filepath.Glob(pattern)
	beforeSet := make(map[string]struct{}, len(before))
	for _, p := range before {
		beforeSet[p] = struct{}{}
	}

	err := runServer(cfgPath)
	if err == nil {
		t.Fatal("expected runServer to fail when review_http bearer token env is unset")
	}
	//Why: Ensure failure came from missing review_http bearer token after config load, not legacy schema rejection.
	if !strings.Contains(err.Error(), missingReviewTokEnv) {
		t.Fatalf("expected error mentioning %s, got: %v", missingReviewTokEnv, err)
	}

	after, _ := filepath.Glob(pattern)
	for _, p := range after {
		if _, existed := beforeSet[p]; !existed {
			t.Errorf("startup failure leaked credentials runtime directory: %s", p)
		}
	}
}
