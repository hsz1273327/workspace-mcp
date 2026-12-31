package subagent

import (
	"slices"
	"testing"
)

func TestSanitizeDirectSubagentEnvPreservesNSSAndNodeTuning(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"LD_PRELOAD=/usr/lib/libnss_wrapper.so",
		"NSS_WRAPPER_PASSWD=/tmp/passwd",
		"NSS_WRAPPER_GROUP=/tmp/group",
		"NODE_OPTIONS=--v8-pool-size=2",
		"UV_THREADPOOL_SIZE=2",
		"GH_TOKEN=secret",
	}
	got := sanitizeDirectSubagentEnv(env)
	for _, want := range []string{
		"LD_PRELOAD=/usr/lib/libnss_wrapper.so",
		"NSS_WRAPPER_PASSWD=/tmp/passwd",
		"NSS_WRAPPER_GROUP=/tmp/group",
		"NODE_OPTIONS=--v8-pool-size=2",
		"UV_THREADPOOL_SIZE=2",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("sanitizeDirectSubagentEnv stripped %q", want)
		}
	}
	if slices.Contains(got, "GH_TOKEN=secret") {
		t.Errorf("sanitizeDirectSubagentEnv leaked GH_TOKEN")
	}
}
