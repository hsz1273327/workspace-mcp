package workspace

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPatchCanonicalContract_AcceptsGitUnifiedDiff(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	if err := os.WriteFile(filepath.Join(repoDir, "mod.txt"), []byte("alpha\nbeta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "del.txt"), []byte("gone\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Canonical multi-file diff --git patch: create + modify + delete.
	patch := strings.Join([]string{
		"diff --git a/mod.txt b/mod.txt",
		"--- a/mod.txt",
		"+++ b/mod.txt",
		"@@ -1,2 +1,2 @@",
		" alpha",
		"-beta",
		"+BETA",
		"diff --git a/new.txt b/new.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/new.txt",
		"@@ -0,0 +1,2 @@",
		"+created",
		"+file",
		"diff --git a/del.txt b/del.txt",
		"deleted file mode 100644",
		"--- a/del.txt",
		"+++ /dev/null",
		"@@ -1,1 +0,0 @@",
		"-gone",
		"",
	}, "\n")

	res, err := svc.ApplyPatch(alias, patch, false)
	if err != nil {
		t.Fatalf("canonical diff --git patch failed: %v", err)
	}
	if len(res.Files) != 3 {
		t.Fatalf("expected 3 file results, got %d: %+v", len(res.Files), res.Files)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "mod.txt")); err != nil || string(got) != "alpha\nBETA\n" {
		t.Fatalf("unexpected mod.txt: %q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "new.txt")); err != nil || string(got) != "created\nfile\n" {
		t.Fatalf("unexpected new.txt: %q err=%v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "del.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected del.txt to be removed, stat err=%v", err)
	}

	// Miscounted canonical diff --git hunk normalizes cleanly.
	miscounted := strings.Join([]string{
		"diff --git a/mod.txt b/mod.txt",
		"--- a/mod.txt",
		"+++ b/mod.txt",
		"@@ -1,9 +1,9 @@",
		" alpha",
		"-BETA",
		"+gamma",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, miscounted, false); err != nil {
		t.Fatalf("miscounted canonical diff --git patch failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "mod.txt")); err != nil || string(got) != "alpha\ngamma\n" {
		t.Fatalf("unexpected mod.txt after miscounted hunk: %q err=%v", string(got), err)
	}
}

func TestPatchCanonicalContract_RejectsNonCanonicalAndAmbiguous(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	orig := "line1\nline2\n"
	if err := os.WriteFile(filepath.Join(repoDir, "target.txt"), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		patch   string
		wantErr error
	}{
		{
			name:    "empty_patch",
			patch:   "   \n\t\n",
			wantErr: ErrPatchParse,
		},
		{
			name: "preamble_before_header",
			patch: strings.Join([]string{
				"here is a patch for you:",
				"diff --git a/target.txt b/target.txt",
				"--- a/target.txt",
				"+++ b/target.txt",
				"@@ -1,2 +1,2 @@",
				" line1",
				"-line2",
				"+CHANGED",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "miscounted_headless_diff_u",
			patch: strings.Join([]string{
				"--- target.txt",
				"+++ target.txt",
				"@@ -1,9 +1,9 @@",
				" line1",
				"-line2",
				"+CHANGED",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "mixed_git_and_plain_diff_u",
			patch: strings.Join([]string{
				"diff --git a/target.txt b/target.txt",
				"--- a/target.txt",
				"+++ b/target.txt",
				"@@ -1,9 +1,9 @@",
				" line1",
				"-line2",
				"+CHANGED",
				"--- target.txt",
				"+++ target.txt",
				"@@ -1,2 +1,2 @@",
				" line1",
				"-line2",
				"+HIJACK",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "mismatched_rename_paths",
			patch: strings.Join([]string{
				"diff --git a/target.txt b/other.txt",
				"--- a/target.txt",
				"+++ b/other.txt",
				"@@ -1,2 +1,2 @@",
				" line1",
				"-line2",
				"+CHANGED",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "git_rename_headers",
			patch: strings.Join([]string{
				"diff --git a/target.txt b/other.txt",
				"similarity index 100%",
				"rename from target.txt",
				"rename to other.txt",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "git_copy_headers",
			patch: strings.Join([]string{
				"diff --git a/target.txt b/other.txt",
				"similarity index 100%",
				"copy from target.txt",
				"copy to other.txt",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "both_dev_null",
			patch: strings.Join([]string{
				"diff --git a/target.txt b/target.txt",
				"--- /dev/null",
				"+++ /dev/null",
				"@@ -0,0 +0,0 @@",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "binary_patch",
			patch: strings.Join([]string{
				"diff --git a/blob.bin b/blob.bin",
				"new file mode 100644",
				"index 0000000..1111111",
				"GIT binary patch",
				"literal 1",
				"Ic${@!",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "modify_without_hunks",
			patch: strings.Join([]string{
				"diff --git a/target.txt b/target.txt",
				"--- a/target.txt",
				"+++ b/target.txt",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
		{
			name: "unsafe_dot_git_path",
			patch: strings.Join([]string{
				"diff --git a/.git/config b/.git/config",
				"--- a/.git/config",
				"+++ b/.git/config",
				"@@ -0,0 +1,1 @@",
				"+bad",
				"",
			}, "\n"),
			wantErr: ErrPatchPolicyBlocked,
		},
		{
			name: "unsafe_traversal_path",
			patch: strings.Join([]string{
				"diff --git a/../escape.txt b/../escape.txt",
				"new file mode 100644",
				"--- /dev/null",
				"+++ b/../escape.txt",
				"@@ -0,0 +1,1 @@",
				"+bad",
				"",
			}, "\n"),
			wantErr: ErrPatchPolicyBlocked,
		},
		{
			//Why: go-gitdiff rejects a//etc/passwd and b//etc/passwd as an inconsistent
			// git file header (ErrPatchParse) before sanitizePatchRelPath runs; direct
			// policy-layer rejection of absolute paths is asserted separately below.
			name: "malformed_double_slash_absolute_header",
			patch: strings.Join([]string{
				"diff --git a//etc/passwd b//etc/passwd",
				"new file mode 100644",
				"--- /dev/null",
				"+++ b//etc/passwd",
				"@@ -0,0 +1,1 @@",
				"+bad",
				"",
			}, "\n"),
			wantErr: ErrPatchParse,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.ApplyPatch(alias, tc.patch, false)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("%s: got err=%v, want %v", tc.name, err, tc.wantErr)
			}
			got, readErr := os.ReadFile(filepath.Join(repoDir, "target.txt"))
			if readErr != nil || string(got) != orig {
				t.Fatalf("%s mutated target.txt: %q err=%v", tc.name, string(got), readErr)
			}
		})
	}
}

func TestNormalizeHunkHeaderCounts_LeavesNonCanonicalVerbatim(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		{
			name: "plain_diff_u",
			input: strings.Join([]string{
				"--- a/foo.txt",
				"+++ b/foo.txt",
				"@@ -1,9 +1,9 @@",
				" a",
				"-b",
				"+c",
				"",
			}, "\n"),
		},
		{
			name: "mixed_git_and_plain",
			input: strings.Join([]string{
				"diff --git a/foo.txt b/foo.txt",
				"--- a/foo.txt",
				"+++ b/foo.txt",
				"@@ -1,9 +1,9 @@",
				" a",
				"-b",
				"+c",
				"--- a/bar.txt",
				"+++ b/bar.txt",
				"@@ -1,2 +1,2 @@",
				" x",
				"-y",
				"+z",
				"",
			}, "\n"),
		},
		{
			name: "malformed_diff_git_header",
			input: strings.Join([]string{
				"diff --git onlyonearg",
				"@@ -1,9 +1,9 @@",
				"-a",
				"+b",
				"",
			}, "\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := normalizeHunkHeaderCounts(tc.input); got != tc.input {
				t.Fatalf("%s: expected verbatim output, got:\n%s", tc.name, got)
			}
		})
	}
}

func TestSanitizePatchRelPath_RejectsAbsoluteAndUnsafePaths(t *testing.T) {
	for _, raw := range []string{"/etc/passwd", `\etc\passwd`, "../escape.txt", ".git/config"} {
		if _, err := sanitizePatchRelPath(raw); !errors.Is(err, ErrPatchPolicyBlocked) {
			t.Fatalf("sanitizePatchRelPath(%q): got err=%v, want ErrPatchPolicyBlocked", raw, err)
		}
	}
}
