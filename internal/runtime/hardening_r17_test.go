package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDevContainerConfig_LocalEnvExcludesProxyAndDockerVars_R17(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCfg := func(t *testing.T, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	blocked := []struct {
		name string
		cfg  string
	}{
		{"HTTP_PROXY", `{"image":"debian:bookworm-slim","containerEnv":{"LEAK":"${localEnv:HTTP_PROXY}"}}`},
		{"HTTPS_PROXY", `{"image":"debian:bookworm-slim","remoteEnv":{"LEAK":"${localEnv:HTTPS_PROXY}"}}`},
		{"ALL_PROXY", `{"image":"debian:bookworm-slim","build":{"args":{"P":"${localEnv:ALL_PROXY}"}}}`},
		{"FTP_PROXY", `{"image":"debian:bookworm-slim","remoteEnv":{"LEAK":"${localEnv:FTP_PROXY}"}}`},
		{"DOCKER_HOST", `{"image":"debian:bookworm-slim","remoteEnv":{"LEAK":"${localEnv:DOCKER_HOST}"}}`},
		{"DOCKER_CONFIG", `{"image":"debian:bookworm-slim","remoteEnv":{"LEAK":"${localEnv:DOCKER_CONFIG}"}}`},
	}
	for _, tc := range blocked {
		t.Run("block_"+tc.name, func(t *testing.T) {
			writeCfg(t, tc.cfg)
			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected ${localEnv:%s} to be rejected in devcontainer.json", tc.name)
			}
		})
	}

	// SanitizeDevContainerEnv must still allow proxy and Docker connection vars for the CLI process itself.
	sanitized := strings.Join(SanitizeDevContainerEnv([]string{
		"PATH=/usr/bin",
		"HTTPS_PROXY=http://user:pass@proxy.internal:8080",
		"DOCKER_HOST=tcp://dind:2375",
		"ADMIN_PASS=secret",
	}), "\n")
	if !strings.Contains(sanitized, "HTTPS_PROXY=") || !strings.Contains(sanitized, "DOCKER_HOST=") {
		t.Fatalf("expected CLI env sanitizer to preserve HTTPS_PROXY and DOCKER_HOST, got:\n%s", sanitized)
	}
	if strings.Contains(sanitized, "ADMIN_PASS=") {
		t.Fatalf("expected CLI env sanitizer to drop ADMIN_PASS, got:\n%s", sanitized)
	}
}
