package runtime

import (
	"slices"
	"testing"
)

func TestSanitizeDevContainerEnvPreservesNSSAndTuningVars(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"GOMAXPROCS=4",
		"LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libnss_wrapper.so",
		"NSS_WRAPPER_PASSWD=/tmp/workspace-mcp-nss-1000.abc/passwd",
		"NSS_WRAPPER_GROUP=/tmp/workspace-mcp-nss-1000.abc/group",
		"NODE_OPTIONS=--v8-pool-size=4",
		"UV_THREADPOOL_SIZE=4",
		"AWS_SECRET_ACCESS_KEY=secret",
		"DOCKER_AUTH_CONFIG={}",
	}
	out := SanitizeDevContainerEnv(in)
	for _, want := range []string{
		"GOMAXPROCS=4",
		"LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libnss_wrapper.so",
		"NSS_WRAPPER_PASSWD=/tmp/workspace-mcp-nss-1000.abc/passwd",
		"NSS_WRAPPER_GROUP=/tmp/workspace-mcp-nss-1000.abc/group",
		"NODE_OPTIONS=--v8-pool-size=4",
		"UV_THREADPOOL_SIZE=4",
	} {
		if !slices.Contains(out, want) {
			t.Errorf("expected %q to be preserved in %v", want, out)
		}
	}
	for _, forbidden := range []string{"AWS_SECRET_ACCESS_KEY=secret", "DOCKER_AUTH_CONFIG={}"} {
		if slices.Contains(out, forbidden) {
			t.Errorf("expected %q to be stripped", forbidden)
		}
	}
	for _, blockedLocal := range []string{
		"GOMAXPROCS", "LD_PRELOAD", "NSS_WRAPPER_PASSWD", "NSS_WRAPPER_GROUP", "NODE_OPTIONS", "UV_THREADPOOL_SIZE",
	} {
		if isAllowedLocalEnvRef(blockedLocal) {
			t.Errorf("isAllowedLocalEnvRef(%q) = true, want false", blockedLocal)
		}
	}
}
