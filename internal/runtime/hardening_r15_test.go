package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDevContainerConfig_FeaturesBuildOptionsCapsAndLocalEnv_R15(t *testing.T) {
	ws := t.TempDir()
	dcDir := filepath.Join(ws, ".devcontainer")
	if err := os.MkdirAll(dcDir, 0o755); err != nil {
		t.Fatalf("mkdir .devcontainer: %v", err)
	}

	writeCfg := func(t *testing.T, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dcDir, "devcontainer.json"), []byte(body), 0o644); err != nil {
			t.Fatalf("write devcontainer.json: %v", err)
		}
	}

	blocked := []struct {
		name string
		cfg  string
	}{
		{"local feature", `{"image":"debian:bookworm-slim","features":{"./evil-feat":{}}}`},
		{"remote feature", `{"image":"debian:bookworm-slim","features":{"ghcr.io/devcontainers/features/docker-in-docker:2":{}}}`},
		{"build.options network host", `{"build":{"dockerfile":"Dockerfile","options":["--network=host"]}}`},
		{"build.options output local", `{"build":{"dockerfile":"Dockerfile","options":["--output=type=local,dest=/tmp/pwn"]}}`},
		{"cap-add MKNOD", `{"image":"debian:bookworm-slim","runArgs":["--cap-add","MKNOD"]}`},
		{"cap-add BPF", `{"image":"debian:bookworm-slim","runArgs":["--cap-add=BPF"]}`},
		{"cap-add SYS_RAWIO", `{"image":"debian:bookworm-slim","runArgs":["--cap-add=SYS_RAWIO"]}`},
		{"pid container namespace", `{"image":"debian:bookworm-slim","runArgs":["--pid=container:workspace-mcp"]}`},
		{"ipc container namespace", `{"image":"debian:bookworm-slim","runArgs":["--ipc","container:other"]}`},
		{"device-cgroup-rule", `{"image":"debian:bookworm-slim","runArgs":["--device-cgroup-rule=c 1:3 rwm"]}`},
		{"gpus all", `{"image":"debian:bookworm-slim","runArgs":["--gpus","all"]}`},
		{"localEnv secret in remoteEnv", `{"image":"debian:bookworm-slim","remoteEnv":{"LEAK":"${localEnv:ADMIN_PASS}"}}`},
		{"localEnv DOCKER_AUTH_CONFIG in containerEnv", `{"image":"debian:bookworm-slim","containerEnv":{"LEAK":"${localEnv:DOCKER_AUTH_CONFIG}"}}`},
		{"localEnv with default for non-allowlisted var", `{"image":"debian:bookworm-slim","build":{"args":{"X":"${localEnv:CUSTOM_SECRET:fallback}"}}}`},
	}

	for _, tc := range blocked {
		t.Run("block_"+tc.name, func(t *testing.T) {
			writeCfg(t, tc.cfg)
			if err := ValidateDevContainerConfig(ws); err == nil {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	allowed := []struct {
		name string
		cfg  string
	}{
		{"empty features and empty build.options", `{"build":{"dockerfile":"Dockerfile","options":[]},"features":{}}`},
		{"allowlisted localEnv LANG and HTTP_PROXY", `{"image":"debian:bookworm-slim","remoteEnv":{"LANG":"${localEnv:LANG:C.UTF-8}","HTTP_PROXY":"${localEnv:HTTP_PROXY}"}}`},
	}
	for _, tc := range allowed {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			writeCfg(t, tc.cfg)
			if err := ValidateDevContainerConfig(ws); err != nil {
				t.Fatalf("expected %s to be allowed, got: %v", tc.name, err)
			}
		})
	}
}

func TestSanitizeDevContainerEnv_StrictAllowlist_R15(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"HOME=/home/dev",
		"DOCKER_HOST=tcp://dind:2375",
		"DOCKER_AUTH_CONFIG={\"auths\":{\"ghcr.io\":{\"auth\":\"secret\"}}}",
		"XDG_CACHE_HOME=/tmp/cache",
		"XDG_SECRET_TOKEN=nope",
		"ADMIN_PASS=hunter2",
		"RANDOM_HOST_VAR=should-not-pass",
	}
	filtered := strings.Join(SanitizeDevContainerEnv(env), "\n")
	for _, mustDrop := range []string{"DOCKER_AUTH_CONFIG=", "XDG_SECRET_TOKEN=", "ADMIN_PASS=", "RANDOM_HOST_VAR="} {
		if strings.Contains(filtered, mustDrop) {
			t.Fatalf("expected %q to be stripped by strict allowlist, got:\n%s", mustDrop, filtered)
		}
	}
	for _, mustKeep := range []string{"PATH=/usr/bin", "HOME=/home/dev", "DOCKER_HOST=tcp://dind:2375", "XDG_CACHE_HOME=/tmp/cache"} {
		if !strings.Contains(filtered, mustKeep) {
			t.Fatalf("expected %q to be preserved by strict allowlist, got:\n%s", mustKeep, filtered)
		}
	}
}
