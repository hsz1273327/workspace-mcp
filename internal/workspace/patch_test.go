package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func setupPatchTestRepo(t *testing.T, allowedProjects []string) (*Service, string, string) {
	t.Helper()
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	allowlist := config.UnrestrictedAllowlist()
	if len(allowedProjects) > 0 {
		allowlist = config.AllowlistFromSlice(allowedProjects)
	}
	guard, err := security.NewPathGuard(root, allowlist)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	return NewService(guard), repoDir, security.WorkspaceAlias("github.com/org/demo")
}

func TestApplyPatchCreateModifyDeleteAndDryRun(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	origContent := "line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\n"
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte(origContent), 0o640); err != nil {
		t.Fatalf("write app.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "obsolete.txt"), []byte("bye1\nbye2\n"), 0o644); err != nil {
		t.Fatalf("write obsolete.txt: %v", err)
	}

	patch := strings.Join([]string{
		"diff --git a/app.txt b/app.txt",
		"--- a/app.txt",
		"+++ b/app.txt",
		"@@ -1,3 +1,3 @@",
		" line1",
		"-line2",
		"+line2-edited",
		" line3",
		"@@ -6,3 +6,4 @@",
		" line6",
		" line7",
		"+line7b",
		" line8",
		"diff --git a/newdir/created.txt b/newdir/created.txt",
		"--- /dev/null",
		"+++ b/newdir/created.txt",
		"@@ -0,0 +1,2 @@",
		"+hello",
		"+world",
		"diff --git a/obsolete.txt b/obsolete.txt",
		"--- a/obsolete.txt",
		"+++ /dev/null",
		"@@ -1,2 +0,0 @@",
		"-bye1",
		"-bye2",
		"",
	}, "\n")

	// 1. Dry run must validate everything without touching disk.
	dryRes, err := svc.ApplyPatch(alias, patch, true)
	if err != nil {
		t.Fatalf("ApplyPatch(dry_run=true) failed: %v", err)
	}
	if !dryRes.DryRun || len(dryRes.Files) != 3 || dryRes.TotalAdded != 4 || dryRes.TotalRemoved != 3 {
		t.Fatalf("unexpected dry_run result: %+v", dryRes)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "app.txt")); string(got) != origContent {
		t.Fatalf("dry_run modified app.txt: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(repoDir, "newdir", "created.txt")); !os.IsNotExist(err) {
		t.Fatalf("dry_run created newdir/created.txt")
	}
	if _, err := os.Stat(filepath.Join(repoDir, "obsolete.txt")); err != nil {
		t.Fatalf("dry_run deleted obsolete.txt: %v", err)
	}

	// 2. Real apply executes all three operations atomically.
	res, err := svc.ApplyPatch(alias, patch, false)
	if err != nil {
		t.Fatalf("ApplyPatch(dry_run=false) failed: %v", err)
	}
	if res.DryRun || res.Project != "github.com/org/demo" || res.Alias != alias {
		t.Fatalf("unexpected apply result metadata: %+v", res)
	}
	wantApp := "line1\nline2-edited\nline3\nline4\nline5\nline6\nline7\nline7b\nline8\n"
	if got, err := os.ReadFile(filepath.Join(repoDir, "app.txt")); err != nil || string(got) != wantApp {
		t.Fatalf("app.txt mismatch: got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "newdir", "created.txt")); err != nil || string(got) != "hello\nworld\n" {
		t.Fatalf("created.txt mismatch: got=%q err=%v", string(got), err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "obsolete.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected obsolete.txt to be deleted, stat err=%v", err)
	}
}

func TestApplyPatchContextMismatchAndMultiFileAtomicity(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	if err := os.WriteFile(filepath.Join(repoDir, "first.txt"), []byte("alpha\nbeta\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "second.txt"), []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// First file hunk is valid, second file hunk has mismatched context.
	patch := strings.Join([]string{
		"--- a/first.txt",
		"+++ b/first.txt",
		"@@ -1,2 +1,2 @@",
		" alpha",
		"-beta",
		"+BETA",
		"--- a/second.txt",
		"+++ b/second.txt",
		"@@ -1,2 +1,2 @@",
		" WRONG_CONTEXT",
		"-two",
		"+TWO",
		"",
	}, "\n")

	if _, err := svc.ApplyPatch(alias, patch, false); err == nil || !strings.Contains(err.Error(), "context mismatch") {
		t.Fatalf("expected context mismatch error, got: %v", err)
	}

	// Verify first.txt was NOT modified (atomic validation before write).
	if got, _ := os.ReadFile(filepath.Join(repoDir, "first.txt")); string(got) != "alpha\nbeta\n" {
		t.Fatalf("first.txt was partially written despite second.txt failure: %q", string(got))
	}
}

func TestApplyPatchNoNewlineAtEOF(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	if err := os.WriteFile(filepath.Join(repoDir, "noeol.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	patch := strings.Join([]string{
		"--- a/noeol.txt",
		"+++ b/noeol.txt",
		"@@ -1 +1 @@",
		"-hello",
		`\ No newline at end of file`,
		"+world",
		`\ No newline at end of file`,
		"",
	}, "\n")

	if _, err := svc.ApplyPatch(alias, patch, false); err != nil {
		t.Fatalf("ApplyPatch no-newline failed: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "noeol.txt")); string(got) != "world" {
		t.Fatalf("expected 'world' without trailing newline, got %q", string(got))
	}
}

func TestApplyPatchSecurityBoundaries(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Prepare .git/config inside repo
	if err := os.MkdirAll(filepath.Join(repoDir, ".git", "hooks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".git", "config"), []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Symlinks: escaping file symlink, dangling escaping symlink, escaping dir symlink
	if err := os.Symlink(outsideFile, filepath.Join(repoDir, "escape-link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outsideDir, "dangling-new.txt"), filepath.Join(repoDir, "dangling-link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(repoDir, "escape-dir")); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		patch string
	}{
		{
			name:  "dotdot traversal",
			patch: "--- /dev/null\n+++ b/../evil.txt\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name:  "absolute path",
			patch: "--- /dev/null\n+++ /tmp/evil.txt\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name:  "dotgit config modify",
			patch: "--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-[core]\n+[alias]\n",
		},
		{
			name:  "dotgit hook create",
			patch: "--- /dev/null\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
		},
		{
			name:  "uppercase dotgit",
			patch: "--- /dev/null\n+++ b/.GIT/evil\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name:  "symlink modify",
			patch: "--- a/escape-link.txt\n+++ b/escape-link.txt\n@@ -1 +1 @@\n-secret\n+pwned\n",
		},
		{
			name:  "dangling symlink create",
			patch: "diff --git a/dangling-link.txt b/dangling-link.txt\n--- /dev/null\n+++ b/dangling-link.txt\n@@ -0,0 +1 @@\n+pwned\n",
		},
		{
			name:  "symlink parent dir create",
			patch: "diff --git a/escape-dir/injected.txt b/escape-dir/injected.txt\n--- /dev/null\n+++ b/escape-dir/injected.txt\n@@ -0,0 +1 @@\n+pwned\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.ApplyPatch(alias, tc.patch, false); err == nil {
				t.Fatalf("expected security rejection for %s, got nil", tc.name)
			}
		})
	}

	// Verify outside file and dangling target were untouched
	if got, _ := os.ReadFile(outsideFile); string(got) != "secret\n" {
		t.Fatalf("outside file modified: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "dangling-new.txt")); !os.IsNotExist(err) {
		t.Fatal("dangling symlink target was created outside workspace")
	}
	if _, err := os.Stat(filepath.Join(outsideDir, "injected.txt")); !os.IsNotExist(err) {
		t.Fatal("file created through symlink dir outside workspace")
	}
}

func TestApplyPatchLimits(t *testing.T) {
	svc, _, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// Oversized raw patch
	oversized := strings.Repeat("a", MaxPatchBytes+1)
	if _, err := svc.ApplyPatch(alias, oversized, false); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected oversized patch rejection, got: %v", err)
	}

	// Too many files
	var many strings.Builder
	for i := 0; i <= MaxPatchFiles; i++ {
		fmt.Fprintf(&many, "--- /dev/null\n+++ b/f%d.txt\n@@ -0,0 +1 @@\n+x\n", i)
	}
	if _, err := svc.ApplyPatch(alias, many.String(), false); err == nil || !strings.Contains(err.Error(), "exceeding maximum") {
		t.Fatalf("expected max files rejection, got: %v", err)
	}
}

func TestApplyPatchRejectsGitMetadataWorkDir(t *testing.T) {
	svc, root, _ := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	gitHooksDir := filepath.Join(root, "github.com", "org", "demo", ".git", "hooks")
	if err := os.MkdirAll(gitHooksDir, 0o755); err != nil {
		t.Fatal(err)
	}
	patch := "--- /dev/null\n+++ b/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n"
	for _, wd := range []string{"github.com/org/demo/.git", "github.com/org/demo/.git/hooks"} {
		if _, err := svc.ApplyPatch(wd, patch, false); err == nil || !strings.Contains(err.Error(), ".git") {
			t.Fatalf("expected apply_patch to reject work_dir %q, got: %v", wd, err)
		}
	}
}

func TestApplyPatchRejectsGitAliasesControlCharsAndBackslash(t *testing.T) {
	svc, _, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	badPaths := []string{
		".git./config",
		".git /config",
		"sub/.GIT./hooks/pre-commit",
		"foo\x01bar.txt",
		"sub\\file.txt",
	}
	for _, target := range badPaths {
		patch := fmt.Sprintf("--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+x\n", target)
		if _, err := svc.ApplyPatch(alias, patch, false); err == nil {
			t.Fatalf("expected apply_patch to reject unsafe target path %q, got nil", target)
		}
	}
}

func TestApplyPatchGitDiffSpecBoundaries(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. Binary patches and git rename patches must be rejected.
	binPatch := "diff --git a/img.png b/img.png\nBinary files a/img.png and b/img.png differ\n"
	if _, err := svc.ApplyPatch(alias, binPatch, true); err == nil || !strings.Contains(err.Error(), "binary patches") {
		t.Fatalf("expected binary patch rejection, got: %v", err)
	}
	renamePatch := "diff --git a/old.txt b/new.txt\nsimilarity index 100%\nrename from old.txt\nrename to new.txt\n"
	if _, err := svc.ApplyPatch(alias, renamePatch, true); err == nil || !strings.Contains(err.Error(), "rename") {
		t.Fatalf("expected rename patch rejection, got: %v", err)
	}

	// 2. Quoted path with spaces and tab-separated timestamp in header.
	quotedPatch := strings.Join([]string{
		`diff --git "a/dir with space/note.txt" "b/dir with space/note.txt"`,
		"--- /dev/null\t1970-01-01 00:00:00 +0000",
		`+++ "b/dir with space/note.txt"` + "\t2026-12-27 00:00:00 +0000",
		"@@ -0,0 +1,2 @@",
		"+hello",
		"+spaces",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, quotedPatch, false); err != nil {
		t.Fatalf("ApplyPatch quoted path failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "dir with space", "note.txt")); err != nil || string(got) != "hello\nspaces\n" {
		t.Fatalf("quoted path content mismatch: got=%q err=%v", string(got), err)
	}

	// 3. Git diff targeting a real "b/" directory must not double-strip "b/".
	bDirPatch := strings.Join([]string{
		"diff --git a/b/nested.txt b/b/nested.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/b/nested.txt",
		"@@ -0,0 +1,1 @@",
		"+inside-b",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, bDirPatch, false); err != nil {
		t.Fatalf("ApplyPatch real b/ dir failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "b", "nested.txt")); err != nil || string(got) != "inside-b\n" {
		t.Fatalf("b/nested.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 4. Traditional unified diff (no diff --git header) whose hunk body adds a line
	// starting with "+diff --git " must still strip the b/ prefix properly.
	if err := os.WriteFile(filepath.Join(repoDir, "doc.txt"), []byte("header\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tradPatch := strings.Join([]string{
		"--- a/doc.txt",
		"+++ b/doc.txt",
		"@@ -1,1 +1,2 @@",
		" header",
		"+diff --git a/x b/x",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, tradPatch, false); err != nil {
		t.Fatalf("ApplyPatch traditional diff with diff --git in body failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "doc.txt")); err != nil || string(got) != "header\ndiff --git a/x b/x\n" {
		t.Fatalf("doc.txt mismatch: got=%q err=%v", string(got), err)
	}
}

func TestApplyPatchTraditionalPrefixAndMixedHeaders(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. Traditional diff targeting a real b/ path must not strip b/.
	if err := os.MkdirAll(filepath.Join(repoDir, "b", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "b", "pkg", "file.go"), []byte("package pkg\n// old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bPathPatch := strings.Join([]string{
		"--- b/pkg/file.go",
		"+++ b/pkg/file.go",
		"@@ -1,2 +1,2 @@",
		" package pkg",
		"-// old",
		"+// new",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, bPathPatch, false); err != nil {
		t.Fatalf("ApplyPatch traditional b/ path failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "b", "pkg", "file.go")); err != nil || string(got) != "package pkg\n// new\n" {
		t.Fatalf("b/pkg/file.go mismatch: got=%q err=%v", string(got), err)
	}

	// 2. Traditional diff targeting a real a/ path must not strip a/ from OldName only.
	if err := os.MkdirAll(filepath.Join(repoDir, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "a", "thing.txt"), []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	aPathPatch := strings.Join([]string{
		"--- a/thing.txt",
		"+++ a/thing.txt",
		"@@ -1,1 +1,1 @@",
		"-before",
		"+after",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, aPathPatch, false); err != nil {
		t.Fatalf("ApplyPatch traditional a/ path failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "a", "thing.txt")); err != nil || string(got) != "after\n" {
		t.Fatalf("a/thing.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 3. Mixed patch (diff --git file followed by traditional a/ + b/ file).
	if err := os.WriteFile(filepath.Join(repoDir, "git.txt"), []byte("g1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "trad.txt"), []byte("t1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mixedPatch := strings.Join([]string{
		"diff --git a/git.txt b/git.txt",
		"--- a/git.txt",
		"+++ b/git.txt",
		"@@ -1,1 +1,1 @@",
		"-g1",
		"+g2",
		"--- a/trad.txt",
		"+++ b/trad.txt",
		"@@ -1,1 +1,1 @@",
		"-t1",
		"+t2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mixedPatch, false); err != nil {
		t.Fatalf("ApplyPatch mixed patch failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "git.txt")); err != nil || string(got) != "g2\n" {
		t.Fatalf("git.txt mismatch: got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "trad.txt")); err != nil || string(got) != "t2\n" {
		t.Fatalf("trad.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 4. Traditional diff with mismatched paths must fail closed instead of silently collapsing.
	mismatchPatch := strings.Join([]string{
		"--- a/git.txt",
		"+++ b/trad.txt",
		"@@ -1,1 +1,1 @@",
		"-g2",
		"+oops",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mismatchPatch, true); err == nil || !strings.Contains(err.Error(), "mismatched paths") {
		t.Fatalf("expected mismatched traditional diff rejection, got: %v", err)
	}
}

func TestApplyPatchHunkBodyHeaderLookalikeAndTraditionalCreateDelete(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. Two-hunk diff where hunk 1 deletes "-- old" and adds "++ new" right before hunk 2
	// ("--- old" / "+++ new" / "@@ -5,1 +5,1 @@") must not be misclassified as a new file header.
	orig := "l1\n-- old\nl3\nl4\nl5\n"
	if err := os.WriteFile(filepath.Join(repoDir, "lookalike.txt"), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	lookalikePatch := strings.Join([]string{
		"--- a/lookalike.txt",
		"+++ b/lookalike.txt",
		"@@ -2,1 +2,1 @@",
		"--- old",
		"+++ new",
		"@@ -5,1 +5,1 @@",
		"-l5",
		"+l5-updated",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, lookalikePatch, false); err != nil {
		t.Fatalf("ApplyPatch lookalike hunk body failed: %v", err)
	}
	want := "l1\n++ new\nl3\nl4\nl5-updated\n"
	if got, err := os.ReadFile(filepath.Join(repoDir, "lookalike.txt")); err != nil || string(got) != want {
		t.Fatalf("lookalike.txt mismatch: got=%q want=%q err=%v", string(got), want, err)
	}

	// 2. Traditional zero-hunk empty file create and delete must succeed and strip canonical a/ and b/.
	if _, err := svc.ApplyPatch(alias, "--- /dev/null\n+++ b/empty-trad.txt\n", false); err != nil {
		t.Fatalf("ApplyPatch zero-hunk traditional create failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "empty-trad.txt")); err != nil || len(got) != 0 {
		t.Fatalf("empty-trad.txt mismatch: got=%q err=%v", string(got), err)
	}
	if _, err := svc.ApplyPatch(alias, "--- a/empty-trad.txt\n+++ /dev/null\n", false); err != nil {
		t.Fatalf("ApplyPatch zero-hunk traditional delete failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "empty-trad.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected empty-trad.txt to be deleted")
	}

	// 3. Consistent traditional create/delete prefix policy: mixed create + modify on same target must be rejected.
	dupCreateMod := strings.Join([]string{
		"--- /dev/null",
		"+++ b/dup.txt",
		"@@ -0,0 +1,1 @@",
		"+hello",
		"--- a/dup.txt",
		"+++ b/dup.txt",
		"@@ -1,1 +1,1 @@",
		"-hello",
		"+world",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, dupCreateMod, false); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("expected duplicate-target rejection for create+modify on dup.txt, got: %v", err)
	}

	// 4. Real b/ and a/ directory create/delete work unambiguously with diff --git headers.
	gitCreateB := strings.Join([]string{
		"diff --git a/b/new.txt b/b/new.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/b/new.txt",
		"@@ -0,0 +1,1 @@",
		"+in-b-dir",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, gitCreateB, false); err != nil {
		t.Fatalf("ApplyPatch git create b/new.txt failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "b", "new.txt")); err != nil || string(got) != "in-b-dir\n" {
		t.Fatalf("b/new.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 5. Mixed empty git-header file followed by a traditional file must both be applied cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, "mixed.txt"), []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mixedPatch := strings.Join([]string{
		"diff --git a/empty-git.txt b/empty-git.txt",
		"new file mode 100644",
		"index 0000000..e69de29",
		"--- a/mixed.txt",
		"+++ b/mixed.txt",
		"@@ -1,1 +1,1 @@",
		"-before",
		"+after",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mixedPatch, false); err != nil {
		t.Fatalf("ApplyPatch mixed empty-git + traditional failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "empty-git.txt")); err != nil || len(got) != 0 {
		t.Fatalf("empty-git.txt mismatch: got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "mixed.txt")); err != nil || string(got) != "after\n" {
		t.Fatalf("mixed.txt mismatch: got=%q err=%v", string(got), err)
	}
}

func TestApplyPatchCRLFPreservationAndFailClosedMalformedSections(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. CRLF file modified by a normal LF-terminated git diff must preserve CR bytes.
	crlfOrig := "line1\r\nold\r\nline3\r\n"
	if err := os.WriteFile(filepath.Join(repoDir, "win.txt"), []byte(crlfOrig), 0o644); err != nil {
		t.Fatal(err)
	}
	crlfPatch := "diff --git a/win.txt b/win.txt\n--- a/win.txt\n+++ b/win.txt\n@@ -1,3 +1,3 @@\n line1\r\n-old\r\n+new\r\n line3\r\n"
	if _, err := svc.ApplyPatch(alias, crlfPatch, false); err != nil {
		t.Fatalf("ApplyPatch CRLF file failed: %v", err)
	}
	wantCRLF := "line1\r\nnew\r\nline3\r\n"
	if got, err := os.ReadFile(filepath.Join(repoDir, "win.txt")); err != nil || string(got) != wantCRLF {
		t.Fatalf("win.txt CRLF mismatch: got=%q want=%q err=%v", string(got), wantCRLF, err)
	}

	// 2. Traditional binary create/delete and malformed zero-hunk trailing content must be rejected.
	tradBinary := "--- /dev/null\n+++ b/img.png\nBinary files /dev/null and b/img.png differ\n"
	if _, err := svc.ApplyPatch(alias, tradBinary, false); err == nil || !strings.Contains(err.Error(), "binary") {
		t.Fatalf("expected binary patch rejection, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "img.png")); !os.IsNotExist(err) {
		t.Fatalf("img.png should not have been created by rejected binary patch")
	}

	corruptZeroHunk := "--- a/win.txt\n+++ /dev/null\nunexpected garbage line\n"
	if _, err := svc.ApplyPatch(alias, corruptZeroHunk, false); err == nil {
		t.Fatal("expected rejection for zero-hunk delete with trailing garbage")
	}

	// 3. Unrecognized preamble line and truncated "--- " without "+++ " must fail closed.
	badPreamble := "garbage preamble line\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1,1 @@\n+hi\n"
	if _, err := svc.ApplyPatch(alias, badPreamble, false); err == nil {
		t.Fatal("expected rejection for unexpected preamble line")
	}
	truncatedHeader := "--- a/truncated.txt\n--- /dev/null\n+++ b/real.txt\n@@ -0,0 +1,1 @@\n+hi\n"
	if _, err := svc.ApplyPatch(alias, truncatedHeader, false); err == nil {
		t.Fatal("expected rejection for stray --- header without matching +++ line")
	}
	// 4. Empty "--- " or "+++ " header paths must fail closed (never treated as /dev/null).
	if _, err := svc.ApplyPatch(alias, "--- a/win.txt\n+++ \n", false); err == nil {
		t.Fatal("expected rejection for empty +++ header path (must not delete file)")
	}
	if _, err := os.Stat(filepath.Join(repoDir, "win.txt")); err != nil {
		t.Fatalf("win.txt must still exist after rejected empty +++ patch: %v", err)
	}
	if _, err := svc.ApplyPatch(alias, "--- \n+++ b/empty-created.txt\n", false); err == nil {
		t.Fatal("expected rejection for empty --- header path (must not create file)")
	}
	if _, err := os.Stat(filepath.Join(repoDir, "empty-created.txt")); !os.IsNotExist(err) {
		t.Fatal("empty-created.txt must not be created by rejected empty --- patch")
	}

	if _, err := os.Stat(filepath.Join(repoDir, "real.txt")); !os.IsNotExist(err) {
		t.Fatalf("real.txt should not have been created by malformed patch")
	}
}

func TestApplyPatchHeaderOnlyGitDeleteAndWhitespaceSeparators(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. Truncated header-only git delete on a non-empty file must fail closed.
	if err := os.WriteFile(filepath.Join(repoDir, "victim.txt"), []byte("important\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	truncatedGitDelete := strings.Join([]string{
		"diff --git a/victim.txt b/victim.txt",
		"deleted file mode 100644",
		"index 1234567..0000000",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, truncatedGitDelete, false); err == nil || !strings.Contains(err.Error(), "requires hunks") {
		t.Fatalf("expected non-empty zero-hunk git delete rejection, got: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "victim.txt")); err != nil || string(got) != "important\n" {
		t.Fatalf("victim.txt must remain intact after rejected delete: got=%q err=%v", string(got), err)
	}

	// 2. Mixed header-only git delete on non-empty file + traditional modify must fail atomically.
	if err := os.WriteFile(filepath.Join(repoDir, "other.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mixedGitDelTrad := strings.Join([]string{
		"diff --git a/victim.txt b/victim.txt",
		"deleted file mode 100644",
		"--- a/other.txt",
		"+++ b/other.txt",
		"@@ -1,1 +1,1 @@",
		"-keep",
		"+changed",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mixedGitDelTrad, false); err == nil || !strings.Contains(err.Error(), "requires hunks") {
		t.Fatalf("expected mixed non-empty git delete rejection, got: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "other.txt")); string(got) != "keep\n" {
		t.Fatalf("other.txt must remain intact after atomic rejection: got=%q", string(got))
	}

	// 3. Header-only git delete on an actually empty file succeeds.
	if err := os.WriteFile(filepath.Join(repoDir, "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyGitDelete := "diff --git a/empty.txt b/empty.txt\ndeleted file mode 100644\nindex e69de29..0000000\n"
	if _, err := svc.ApplyPatch(alias, emptyGitDelete, false); err != nil {
		t.Fatalf("empty git delete failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "empty.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected empty.txt to be deleted")
	}

	// 4. Whitespace-only separator lines between hunks and sections + bare empty context lines must work.
	if err := os.WriteFile(filepath.Join(repoDir, "sep.txt"), []byte("a\n\nb\nc\nd\ne\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sepPatch := strings.Join([]string{
		"--- a/sep.txt",
		"+++ b/sep.txt",
		"@@ -1,3 +1,3 @@",
		" a",
		"",
		"-b",
		"+B",
		"   ",
		"@@ -5,2 +5,2 @@",
		" d",
		"-e",
		"+E",
		"\t",
		"--- /dev/null",
		"+++ b/trad-created.txt",
		"@@ -0,0 +1,2 @@",
		"+line1",
		"+line2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, sepPatch, false); err != nil {
		t.Fatalf("ApplyPatch with whitespace separators and bare empty context failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "sep.txt")); err != nil || string(got) != "a\n\nB\nc\nd\nE\n" {
		t.Fatalf("sep.txt mismatch: got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "trad-created.txt")); err != nil || string(got) != "line1\nline2\n" {
		t.Fatalf("trad-created.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 5. Traditional delete patch with hunks succeeds and removes the file.
	tradDelWithHunks := strings.Join([]string{
		"--- a/trad-created.txt",
		"+++ /dev/null",
		"@@ -1,2 +0,0 @@",
		"-line1",
		"-line2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, tradDelWithHunks, false); err != nil {
		t.Fatalf("ApplyPatch traditional delete with hunks failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "trad-created.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected trad-created.txt to be deleted")
	}

	// 6. No-flags diff --git header followed by conflicting ---/+++ paths must fail closed.
	if err := os.WriteFile(filepath.Join(repoDir, "foo.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "bar.txt"), []byte("a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	conflictingGitHeader := strings.Join([]string{
		"diff --git a/foo.txt b/foo.txt",
		"index 1111111..2222222 100644",
		"--- a/bar.txt",
		"+++ b/bar.txt",
		"@@ -1,1 +1,1 @@",
		"-a",
		"+b",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, conflictingGitHeader, false); err == nil {
		t.Fatal("expected rejection for diff --git section with conflicting ---/+++ paths")
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "foo.txt")); string(got) != "a\n" {
		t.Fatalf("foo.txt must remain intact after rejected conflicting patch: got=%q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "bar.txt")); string(got) != "a\n" {
		t.Fatalf("bar.txt must remain intact after rejected conflicting patch: got=%q", string(got))
	}

	// 7. Unparseable diff --git line combined with a following ---/+++ pair must fail closed.
	malformedGitHeader := strings.Join([]string{
		"diff --git not-a-valid-header",
		"--- a/bar.txt",
		"+++ b/bar.txt",
		"@@ -1,1 +1,1 @@",
		"-a",
		"+b",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, malformedGitHeader, false); err == nil {
		t.Fatal("expected rejection for unparseable diff --git header")
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "bar.txt")); string(got) != "a\n" {
		t.Fatalf("bar.txt must remain intact after rejected malformed diff --git: got=%q", string(got))
	}

	// 8. Truncated final hunk must not consume the synthetic trailing "" from strings.Split as an empty context line.
	if err := os.WriteFile(filepath.Join(repoDir, "blank.txt"), []byte("\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApplyPatch(alias, "--- a/blank.txt\n+++ b/blank.txt\n@@ -1 +1 @@\n", false); err == nil {
		t.Fatal("expected rejection for header-only truncated final hunk")
	}
	if _, err := svc.ApplyPatch(alias, "--- a/blank.txt\n+++ b/blank.txt\n@@ -1 +1,2 @@\n+y\n", false); err == nil {
		t.Fatal("expected rejection for truncated final hunk missing trailing empty context line")
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "blank.txt")); string(got) != "\n" {
		t.Fatalf("blank.txt must remain intact after rejected truncated hunks: got=%q", string(got))
	}

	// 9. Legitimate bare-empty final context line (encoded with trailing "\n\n") succeeds.
	if _, err := svc.ApplyPatch(alias, "--- a/blank.txt\n+++ b/blank.txt\n@@ -1 +1,2 @@\n+y\n\n", false); err != nil {
		t.Fatalf("ApplyPatch with legitimate bare-empty final context line failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "blank.txt")); err != nil || string(got) != "y\n\n" {
		t.Fatalf("blank.txt mismatch: got=%q err=%v", string(got), err)
	}
}
