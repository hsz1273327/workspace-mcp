package security

import (
	"strings"
	"testing"
)

func TestStripAmbientGitRepoEnv_R25(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"HOME=/home/dev",
		"GIT_DIR=/tmp/outside/.git",
		"GIT_WORK_TREE=/tmp/outside",
		"GIT_INDEX_FILE=/tmp/outside/index",
		"GIT_COMMON_DIR=/tmp/outside/common",
		"GIT_OBJECT_DIRECTORY=/tmp/outside/objects",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES=/tmp/outside/alt",
		"GIT_NAMESPACE=evil",
		"GIT_SUPER_PREFIX=sub/",
		"GIT_CEILING_DIRECTORIES=/tmp",
		"GIT_DISCOVERY_ACROSS_FILESYSTEM=1",
		"GIT_CONFIG_PARAMETERS='core.hooksPath=/tmp/evil'",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=core.hooksPath",
		"GIT_CONFIG_VALUE_0=/tmp/evil",
		"GIT_NO_REPLACE_OBJECTS=0",
		"GIT_REPLACE_REF_BASE=refs/custom",
	}

	got := StripAmbientGitRepoEnv(in)
	if len(got) != 2 {
		t.Fatalf("expected only PATH and HOME to survive, got %v", got)
	}
	for _, kv := range got {
		if strings.HasPrefix(strings.ToUpper(kv), "GIT_") {
			t.Fatalf("expected ambient git repo/config var to be stripped, got %q", kv)
		}
	}
	if got[0] != "PATH=/usr/bin" || got[1] != "HOME=/home/dev" {
		t.Fatalf("unexpected surviving env: %v", got)
	}
}
