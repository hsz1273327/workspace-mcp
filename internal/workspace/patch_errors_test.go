package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyPatchTypedSentinels(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, nil)
	if err := os.WriteFile(filepath.Join(repoDir, "hello.txt"), []byte("hello\nworld\n"), 0o644); err != nil {
		t.Fatalf("write hello.txt: %v", err)
	}
	if err := os.Symlink(filepath.Join(repoDir, "hello.txt"), filepath.Join(repoDir, "link.txt")); err != nil {
		t.Fatalf("symlink link.txt: %v", err)
	}
	notDirRepo := filepath.Join(filepath.Dir(repoDir), "not-a-dir")
	if err := os.WriteFile(notDirRepo, []byte("file"), 0o644); err != nil {
		t.Fatalf("write not-a-dir: %v", err)
	}

	validPatch := strings.Join([]string{
		"--- a/hello.txt",
		"+++ b/hello.txt",
		"@@ -1,2 +1,2 @@",
		" hello",
		"-world",
		"+patched",
		"",
	}, "\n")

	var tooManyFiles strings.Builder
	for i := 0; i < MaxPatchFiles+1; i++ {
		fmt.Fprintf(&tooManyFiles, "--- /dev/null\n+++ b/f%03d.txt\n@@ -0,0 +1,1 @@\n+x\n", i)
	}

	tests := []struct {
		name    string
		workDir string
		patch   string
		wantErr error
	}{
		{
			name:    "empty_work_dir",
			workDir: "",
			patch:   validPatch,
			wantErr: ErrPatchInvalidInput,
		},
		{
			name:    "non_repo_work_dir",
			workDir: "github.com/org",
			patch:   validPatch,
			wantErr: ErrPatchInvalidInput,
		},
		{
			name:    "non_directory_work_dir",
			workDir: "github.com/org/not-a-dir",
			patch:   validPatch,
			wantErr: ErrPatchInvalidInput,
		},
		{
			name:    "exceeds_max_patch_files",
			workDir: alias,
			patch:   tooManyFiles.String(),
			wantErr: ErrPatchInvalidInput,
		},
		{
			name:    "work_dir_escapes_workspace",
			workDir: "../../etc",
			patch:   validPatch,
			wantErr: ErrPatchPolicyBlocked,
		},
		{
			name:    "patch_targets_git_metadata",
			workDir: alias,
			patch:   "--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1,1 @@\n+bad\n",
			wantErr: ErrPatchPolicyBlocked,
		},
		{
			name:    "patch_targets_symlink",
			workDir: alias,
			patch:   "--- a/link.txt\n+++ b/link.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+bad\n",
			wantErr: ErrPatchPolicyBlocked,
		},
		{
			name:    "empty_patch",
			workDir: alias,
			patch:   "",
			wantErr: ErrPatchParse,
		},
		{
			name:    "malformed_diff",
			workDir: alias,
			patch:   "not a valid unified diff\n",
			wantErr: ErrPatchParse,
		},
		{
			name:    "context_mismatch",
			workDir: alias,
			patch:   "--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n stale-line\n-world\n+patched\n",
			wantErr: ErrPatchContextMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.ApplyPatch(tc.workDir, tc.patch, true)
			if err == nil {
				t.Fatalf("expected error matching %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("errors.Is(%v, %v) = false", err, tc.wantErr)
			}
		})
	}
}
