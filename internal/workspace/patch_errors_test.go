package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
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
		"diff --git a/hello.txt b/hello.txt",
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
		fmt.Fprintf(&tooManyFiles, "diff --git a/f%03d.txt b/f%03d.txt\nnew file mode 100644\n--- /dev/null\n+++ b/f%03d.txt\n@@ -0,0 +1,1 @@\n+x\n", i, i, i)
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
			patch:   "diff --git a/.git/config b/.git/config\nnew file mode 100644\n--- /dev/null\n+++ b/.git/config\n@@ -0,0 +1,1 @@\n+bad\n",
			wantErr: ErrPatchPolicyBlocked,
		},
		{
			name:    "patch_targets_symlink",
			workDir: alias,
			patch:   "diff --git a/link.txt b/link.txt\n--- a/link.txt\n+++ b/link.txt\n@@ -1,2 +1,2 @@\n hello\n-world\n+bad\n",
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
			patch:   "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,2 +1,2 @@\n stale-line\n-world\n+patched\n",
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

func TestApplyPatchWorkDirPolicyKeywordInPathNotSpoofed(t *testing.T) {
	svc, _, _ := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	validPatch := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,1 +1,1 @@\n-old\n+new\n"

	// "github.com/symlink" is not a 3-segment <host>/<owner>/<repo> path; the
	// "symlink" segment inside the quoted path must not spoof ErrPatchPolicyBlocked.
	_, err := svc.ApplyPatch("github.com/symlink", validPatch, true)
	if err == nil {
		t.Fatal("expected error for non-repo work_dir containing policy keyword, got nil")
	}
	if !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("errors.Is(%v, ErrPatchInvalidInput) = false", err)
	}
	if errors.Is(err, ErrPatchPolicyBlocked) {
		t.Fatalf("errors.Is(%v, ErrPatchPolicyBlocked) = true, want false", err)
	}
}

func TestApplyPatchWorkDirUnknownAliasAndUnquotedPathError(t *testing.T) {
	svc, _, _ := setupPatchTestRepo(t, nil)
	validPatch := "diff --git a/hello.txt b/hello.txt\n--- a/hello.txt\n+++ b/hello.txt\n@@ -1,1 +1,1 @@\n-old\n+new\n"

	_, err := svc.ApplyPatch("ws_unknown_deadbeef", validPatch, true)
	if err == nil {
		t.Fatal("expected error for unknown workspace alias, got nil")
	}
	if !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("errors.Is(%v, ErrPatchInvalidInput) = false, want true", err)
	}

	pathErr := &os.PathError{
		Op:   "stat",
		Path: "/workspaces/github.com/org/demo/symlink/child",
		Err:  syscall.ENOTDIR,
	}
	wrapped := wrapPatchWorkDirResolveError("github.com/org/demo", fmt.Errorf("stat directory: %w", pathErr))
	if errors.Is(wrapped, ErrPatchPolicyBlocked) {
		t.Fatalf("unquoted PathError path containing keyword spoofed ErrPatchPolicyBlocked: %v", wrapped)
	}
}
