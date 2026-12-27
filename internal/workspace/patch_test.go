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
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/newdir/created.txt",
		"@@ -0,0 +1,2 @@",
		"+hello",
		"+world",
		"diff --git a/obsolete.txt b/obsolete.txt",
		"deleted file mode 100644",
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
		"diff --git a/first.txt b/first.txt",
		"--- a/first.txt",
		"+++ b/first.txt",
		"@@ -1,2 +1,2 @@",
		" alpha",
		"-beta",
		"+BETA",
		"diff --git a/second.txt b/second.txt",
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
		"diff --git a/noeol.txt b/noeol.txt",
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
			patch: "diff --git a/../evil.txt b/../evil.txt\nnew file mode 100644\n--- /dev/null\n+++ b/../evil.txt\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name:  "absolute path",
			patch: "diff --git a/evil.txt b/evil.txt\nnew file mode 100644\n--- /dev/null\n+++ /tmp/evil.txt\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name:  "dotgit config modify",
			patch: "diff --git a/.git/config b/.git/config\n--- a/.git/config\n+++ b/.git/config\n@@ -1 +1 @@\n-[core]\n+[alias]\n",
		},
		{
			name:  "dotgit hook create",
			patch: "diff --git a/.git/hooks/pre-commit b/.git/hooks/pre-commit\nnew file mode 100644\n--- /dev/null\n+++ b/.git/hooks/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n",
		},
		{
			name:  "uppercase dotgit",
			patch: "diff --git a/.GIT/evil b/.GIT/evil\nnew file mode 100644\n--- /dev/null\n+++ b/.GIT/evil\n@@ -0,0 +1 @@\n+pwn\n",
		},
		{
			name:  "symlink modify",
			patch: "diff --git a/escape-link.txt b/escape-link.txt\n--- a/escape-link.txt\n+++ b/escape-link.txt\n@@ -1 +1 @@\n-secret\n+pwned\n",
		},
		{
			name:  "dangling symlink create",
			patch: "diff --git a/dangling-link.txt b/dangling-link.txt\nnew file mode 100644\n--- /dev/null\n+++ b/dangling-link.txt\n@@ -0,0 +1 @@\n+pwned\n",
		},
		{
			name:  "symlink parent dir create",
			patch: "diff --git a/escape-dir/injected.txt b/escape-dir/injected.txt\nnew file mode 100644\n--- /dev/null\n+++ b/escape-dir/injected.txt\n@@ -0,0 +1 @@\n+pwned\n",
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
		fmt.Fprintf(&many, "diff --git a/f%d.txt b/f%d.txt\nnew file mode 100644\n--- /dev/null\n+++ b/f%d.txt\n@@ -0,0 +1 @@\n+x\n", i, i, i)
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
	patch := "diff --git a/pre-commit b/pre-commit\nnew file mode 100644\n--- /dev/null\n+++ b/pre-commit\n@@ -0,0 +1 @@\n+#!/bin/sh\n"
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
		`sub\file.txt`,
	}
	for _, target := range badPaths {
		patch := fmt.Sprintf("diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1 @@\n+x\n", target, target, target)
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
		"new file mode 100644",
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

	// 3. Git diff targeting real "b/" and "a/" directories must not double-strip prefixes.
	bDirPatch := strings.Join([]string{
		"diff --git a/b/nested.txt b/b/nested.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/b/nested.txt",
		"@@ -0,0 +1,1 @@",
		"+inside-b",
		"diff --git a/a/thing.txt b/a/thing.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/a/thing.txt",
		"@@ -0,0 +1,1 @@",
		"+inside-a",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, bDirPatch, false); err != nil {
		t.Fatalf("ApplyPatch real a/ and b/ dirs failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "b", "nested.txt")); err != nil || string(got) != "inside-b\n" {
		t.Fatalf("b/nested.txt mismatch: got=%q err=%v", string(got), err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "a", "thing.txt")); err != nil || string(got) != "inside-a\n" {
		t.Fatalf("a/thing.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 4. CRLF file modified by a normal LF-terminated git diff must preserve CR bytes.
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

	// 5. Duplicate target file in the same patch must be rejected.
	dupPatch := strings.Join([]string{
		"diff --git a/dup.txt b/dup.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/dup.txt",
		"@@ -0,0 +1,1 @@",
		"+hello",
		"diff --git a/dup.txt b/dup.txt",
		"--- a/dup.txt",
		"+++ b/dup.txt",
		"@@ -1,1 +1,1 @@",
		"-hello",
		"+world",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, dupPatch, false); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("expected duplicate-target rejection, got: %v", err)
	}
}

func TestApplyPatchStrictGitContractAndEmptyFileLifecycle(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. Headerless traditional diff -u patches must fail closed.
	if err := os.WriteFile(filepath.Join(repoDir, "trad.txt"), []byte("before\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	headerless := "--- a/trad.txt\n+++ b/trad.txt\n@@ -1,1 +1,1 @@\n-before\n+after\n"
	if _, err := svc.ApplyPatch(alias, headerless, false); err == nil || !strings.Contains(err.Error(), "diff --git") {
		t.Fatalf("expected strict git diff rejection for headerless patch, got: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "trad.txt")); string(got) != "before\n" {
		t.Fatalf("trad.txt must remain intact: got=%q", string(got))
	}

	// 2. Non-empty preamble before diff --git must fail closed.
	badPreamble := "garbage preamble\ndiff --git a/ok.txt b/ok.txt\nnew file mode 100644\n--- /dev/null\n+++ b/ok.txt\n@@ -0,0 +1,1 @@\n+hi\n"
	if _, err := svc.ApplyPatch(alias, badPreamble, false); err == nil {
		t.Fatal("expected rejection for non-empty preamble before diff --git")
	}

	// 3. Truncated header-only git delete on a non-empty file must fail closed.
	truncatedGitDelete := "diff --git a/trad.txt b/trad.txt\ndeleted file mode 100644\nindex 1234567..0000000\n"
	if _, err := svc.ApplyPatch(alias, truncatedGitDelete, false); err == nil || !strings.Contains(err.Error(), "requires hunks") {
		t.Fatalf("expected non-empty zero-hunk git delete rejection, got: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "trad.txt")); string(got) != "before\n" {
		t.Fatalf("trad.txt must remain intact after rejected zero-hunk delete: got=%q", string(got))
	}

	// 4. Standard git empty-file create and delete succeed.
	emptyCreate := "diff --git a/empty.txt b/empty.txt\nnew file mode 100644\nindex 0000000..e69de29\n"
	if _, err := svc.ApplyPatch(alias, emptyCreate, false); err != nil {
		t.Fatalf("empty git create failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "empty.txt")); err != nil || len(got) != 0 {
		t.Fatalf("empty.txt mismatch: got=%q err=%v", string(got), err)
	}
	emptyDelete := "diff --git a/empty.txt b/empty.txt\ndeleted file mode 100644\nindex e69de29..0000000\n"
	if _, err := svc.ApplyPatch(alias, emptyDelete, false); err != nil {
		t.Fatalf("empty git delete failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "empty.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected empty.txt to be deleted")
	}

	// 5. Bare empty context line in a standard git diff hunk succeeds.
	if err := os.WriteFile(filepath.Join(repoDir, "blank.txt"), []byte("a\n\nb\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bareEmptyCtx := "diff --git a/blank.txt b/blank.txt\n--- a/blank.txt\n+++ b/blank.txt\n@@ -1,3 +1,3 @@\n a\n\n-b\n+B\n"
	if _, err := svc.ApplyPatch(alias, bareEmptyCtx, false); err != nil {
		t.Fatalf("ApplyPatch bare empty context failed: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(repoDir, "blank.txt")); err != nil || string(got) != "a\n\nB\n" {
		t.Fatalf("blank.txt mismatch: got=%q err=%v", string(got), err)
	}

	// 6. Valid git diff section followed by a headerless traditional diff -u section must fail closed.
	mixed := "diff --git a/blank.txt b/blank.txt\n--- a/blank.txt\n+++ b/blank.txt\n@@ -1,3 +1,3 @@\n a\n\n-B\n+b\n--- a/trad.txt\n+++ b/trad.txt\n@@ -1,1 +1,1 @@\n-before\n+after\n"
	if _, err := svc.ApplyPatch(alias, mixed, false); err == nil || !strings.Contains(err.Error(), "diff --git") {
		t.Fatalf("expected strict per-file diff --git rejection for mixed patch, got: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "blank.txt")); string(got) != "a\n\nB\n" {
		t.Fatalf("blank.txt must remain intact after rejected mixed patch: got=%q", string(got))
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "trad.txt")); string(got) != "before\n" {
		t.Fatalf("trad.txt must remain intact after rejected mixed patch: got=%q", string(got))
	}
}
