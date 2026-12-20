package runtime

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateDevContainerRunArgsRejectsHostPathFlags(t *testing.T) {
	ws := t.TempDir()
	blockedCases := [][]any{
		{"--env-file=/etc/passwd"},
		{"--env-file", "/etc/passwd"},
		{"--cidfile=/tmp/cid"},
		{"--cidfile", "/tmp/cid"},
		{"--label-file=/tmp/labels"},
		{"--volumes-from=other-container"},
		{"--volumes-from", "other-container"},
	}
	for _, raw := range blockedCases {
		if err := validateRunArgs(raw, ws); err == nil {
			t.Errorf("expected validateRunArgs(%v) to reject host-path/volumes-from flag", raw)
		}
	}
}

func TestComputeRelativeSubdirHandlesDotDotPrefixNames(t *testing.T) {
	repoRoot := filepath.Join(t.TempDir(), "repo")
	dotDotDir := filepath.Join(repoRoot, "..foo")
	if got := computeRelativeSubdir(repoRoot, dotDotDir); got != "..foo" {
		t.Fatalf("computeRelativeSubdir(%q, %q) = %q, want %q", repoRoot, dotDotDir, got, "..foo")
	}
	outside := filepath.Join(filepath.Dir(repoRoot), "other")
	if got := computeRelativeSubdir(repoRoot, outside); got != "" {
		t.Fatalf("computeRelativeSubdir(%q, %q) = %q, want empty", repoRoot, outside, got)
	}
}

func TestRunBoundedCombinedOutputCapsLargeOutput(t *testing.T) {
	cmd := exec.Command("sh", "-c", "dd if=/dev/zero bs=1024 count=64 2>/dev/null | tr '\\0' 'x'")
	out, err := runBoundedCombinedOutput(context.Background(), cmd, 1024)
	if err != nil {
		t.Fatalf("runBoundedCombinedOutput: %v", err)
	}
	if !strings.Contains(out, "[output truncated]") {
		t.Fatalf("expected truncated marker, got len=%d", len(out))
	}
	if len(out) > 1024+64 {
		t.Fatalf("output exceeded bounded cap: len=%d", len(out))
	}
}
