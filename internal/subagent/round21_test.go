package subagent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestEnforceWritePolicy_DeniesNestedGitMetadataUnderBroadWritableGlob(t *testing.T) {
	repoRoot := t.TempDir()
	nestedGitDir := filepath.Join(repoRoot, "sub", ".git")
	if err := os.MkdirAll(nestedGitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origGitCfg := "[core]\n\trepositoryformatversion = 0\n"
	if err := os.WriteFile(filepath.Join(nestedGitDir, "config"), []byte(origGitCfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "sub", "app.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	snap, err := CaptureWorkspaceSnapshot(repoRoot)
	if err != nil {
		t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
	}

	// Mutate both allowed file sub/app.go and nested sub/.git/config.
	if err := os.WriteFile(filepath.Join(repoRoot, "sub", "app.go"), []byte("package sub\n// updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nestedGitDir, "config"), []byte("[core]\n\thooksPath = /tmp/evil\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Even with broad writable_paths ["sub/**"] and empty deniedGlobs, nested .git must be rejected as a violation.
	audit, err := EnforceWritePolicy(snap, repoRoot, []string{"sub/**"}, nil)
	if err == nil {
		t.Fatal("expected fail-closed rollback error when nested .git skipped dir is mutated")
	}
	if !audit.PolicyViolation {
		t.Fatal("expected PolicyViolation=true when nested sub/.git/config is mutated under sub/**")
	}
	if !slices.Contains(audit.ViolatedPaths, "sub/.git") {
		t.Fatalf("expected sub/.git in ViolatedPaths, got %v", audit.ViolatedPaths)
	}
	if !slices.Contains(audit.AllowedChanges, "sub/app.go") {
		t.Fatalf("expected sub/app.go in AllowedChanges, got %v", audit.AllowedChanges)
	}
}
