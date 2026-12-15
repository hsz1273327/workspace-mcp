package runtime

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateDevContainerConfig_TopLevelSecurityEmbeddedVarAndNestedLocalEnv_R16(t *testing.T) {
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
		{"top-level privileged true", `{"image":"debian:bookworm-slim","privileged":true}`},
		{"top-level privileged string", `{"image":"debian:bookworm-slim","privileged":"true"}`},
		{"top-level capAdd SYS_ADMIN", `{"image":"debian:bookworm-slim","capAdd":["SYS_ADMIN"]}`},
		{"top-level capAdd SYS_PTRACE", `{"image":"debian:bookworm-slim","capAdd":["SYS_PTRACE"]}`},
		{"top-level securityOpt seccomp unconfined", `{"image":"debian:bookworm-slim","securityOpt":["seccomp=unconfined"]}`},
		{"top-level securityOpt apparmor unconfined", `{"image":"debian:bookworm-slim","securityOpt":["apparmor:unconfined"]}`},
		{"top-level securityOpt label disable", `{"image":"debian:bookworm-slim","securityOpt":["label=disable"]}`},
		{"embedded var in build.context", `{"build":{"dockerfile":"Dockerfile","context":"../..${localWorkspaceFolder}"}}`},
		{"embedded var in build.dockerfile", `{"build":{"dockerfile":"${localWorkspaceFolder}/../Dockerfile"}}`},
		{"embedded var in mount source after prefix", `{"image":"debian:bookworm-slim","mounts":["type=bind,source=${localWorkspaceFolder}/..${localEnv:HOME},target=/mnt"]}`},
		{"embedded var in mount source non-prefix", `{"image":"debian:bookworm-slim","mounts":["type=bind,source=foo${localWorkspaceFolder},target=/mnt"]}`},
		{"embedded var in runArgs -v", `{"image":"debian:bookworm-slim","runArgs":["-v","foo${localWorkspaceFolder}:/mnt"]}`},
		{"nested localEnv secret in default", `{"image":"debian:bookworm-slim","remoteEnv":{"LEAK":"${localEnv:LANG:${localEnv:ADMIN_PASS}}"}}`},
		{"nested localEnv secret in containerEnv default", `{"image":"debian:bookworm-slim","containerEnv":{"LEAK":"${localEnv:TERM:prefix-${localEnv:DOCKER_AUTH_CONFIG}}"}}`},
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
		{"safe top-level defaults", `{"image":"debian:bookworm-slim","privileged":false,"capAdd":[],"securityOpt":[]}`},
		{"safe securityOpt no-new-privileges", `{"image":"debian:bookworm-slim","securityOpt":["no-new-privileges:true"]}`},
		{"nested allowlisted localEnv default", `{"image":"debian:bookworm-slim","remoteEnv":{"LANG":"${localEnv:LANG:${localEnv:LC_ALL:C.UTF-8}}"}}`},
		{"valid workspace mount", `{"image":"debian:bookworm-slim","mounts":["type=bind,source=${localWorkspaceFolder}/data,target=/data"]}`},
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
