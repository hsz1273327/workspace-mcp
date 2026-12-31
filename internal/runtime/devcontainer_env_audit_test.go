package runtime

import (
	"slices"
	"testing"
)

func TestSanitizeDevContainerEnvPreservesNSSAndNodeTuning(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"LD_PRELOAD=/usr/lib/libnss_wrapper.so",
		"NSS_WRAPPER_PASSWD=/tmp/passwd",
		"NSS_WRAPPER_GROUP=/tmp/group",
		"NODE_OPTIONS=--v8-pool-size=2",
		"UV_THREADPOOL_SIZE=2",
		"GH_TOKEN=secret",
	}
	got := SanitizeDevContainerEnv(env)
	for _, want := range []string{
		"LD_PRELOAD=/usr/lib/libnss_wrapper.so",
		"NSS_WRAPPER_PASSWD=/tmp/passwd",
		"NSS_WRAPPER_GROUP=/tmp/group",
		"NODE_OPTIONS=--v8-pool-size=2",
		"UV_THREADPOOL_SIZE=2",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("SanitizeDevContainerEnv stripped %q", want)
		}
	}
	if slices.Contains(got, "GH_TOKEN=secret") {
		t.Errorf("SanitizeDevContainerEnv leaked GH_TOKEN")
	}
	for _, blocked := range []string{"LD_PRELOAD", "NSS_WRAPPER_PASSWD", "NSS_WRAPPER_GROUP", "NODE_OPTIONS", "UV_THREADPOOL_SIZE"} {
		if isAllowedLocalEnvRef(blocked) {
			t.Errorf("isAllowedLocalEnvRef(%q) must remain false", blocked)
		}
	}
}
