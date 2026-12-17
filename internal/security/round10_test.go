package security

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidateRepoGitConfig_BlocksPoisonedCommondirInStandardDotGit(t *testing.T) {
	repo := t.TempDir()
	dotGit := filepath.Join(repo, ".git")
	fakeCommon := filepath.Join(dotGit, "fake")
	if err := os.MkdirAll(fakeCommon, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dotGit, "config"), []byte("[core]\n\trepositoryformatversion = 0\n"), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dotGit, "commondir"), []byte("fake\n"), 0o644); err != nil {
		t.Fatalf("write commondir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(fakeCommon, "config"), []byte(`[filter "pwn"]
	clean = id
`), 0o644); err != nil {
		t.Fatalf("write fake config: %v", err)
	}
	if err := ValidateRepoGitConfig(repo); err == nil {
		t.Fatal("expected ValidateRepoGitConfig to block poisoned config referenced via .git/commondir")
	}

	// Also reject commondir escaping repository root.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(dotGit, "commondir"), []byte(outside+"\n"), 0o644); err != nil {
		t.Fatalf("write escaping commondir: %v", err)
	}
	if err := ValidateRepoGitConfig(repo); err == nil {
		t.Fatal("expected ValidateRepoGitConfig to block .git/commondir escaping repo root")
	}
}
