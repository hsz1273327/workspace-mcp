package workspace

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestApplyPatchTolerantHunkCountsAndFuzzyOffset(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	orig := strings.Join([]string{
		"line 1",
		"line 2",
		"line 3",
		"line 4",
		"line 5",
		"unique anchor start",
		"target old",
		"unique anchor end",
		"line 9",
		"line 10",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(repoDir, "app.txt"), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Miscounted hunk header (-6,99 +6,99 instead of -6,3 +6,3) AND shifted line number (-2 instead of -6).
	patch := strings.Join([]string{
		"diff --git a/app.txt b/app.txt",
		"--- a/app.txt",
		"+++ b/app.txt",
		"@@ -2,99 +2,99 @@",
		" unique anchor start",
		"-target old",
		"+target new",
		"+target extra",
		" unique anchor end",
		"",
	}, "\n")
	res, err := svc.ApplyPatch(alias, patch, false)
	if err != nil {
		t.Fatalf("tolerant ApplyPatch failed: %v", err)
	}
	if res.TotalAdded != 2 || res.TotalRemoved != 1 {
		t.Fatalf("unexpected patch counts: %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(repoDir, "app.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "unique anchor start\ntarget new\ntarget extra\nunique anchor end\n") {
		t.Fatalf("unexpected patched content:\n%s", string(got))
	}

	// 2. Ambiguous fuzzy offset (>=2 identical context blocks) MUST fail closed.
	dup := strings.Join([]string{
		"header",
		"block start",
		"value = 1",
		"block end",
		"middle",
		"block start",
		"value = 1",
		"block end",
		"",
	}, "\n")
	if err := os.WriteFile(filepath.Join(repoDir, "dup.txt"), []byte(dup), 0o644); err != nil {
		t.Fatal(err)
	}
	ambiguousPatch := strings.Join([]string{
		"diff --git a/dup.txt b/dup.txt",
		"--- a/dup.txt",
		"+++ b/dup.txt",
		"@@ -1,3 +1,3 @@",
		" block start",
		"-value = 1",
		"+value = 2",
		" block end",
		"",
	}, "\n")
	_, err = svc.ApplyPatch(alias, ambiguousPatch, false)
	if !errors.Is(err, ErrPatchContextMismatch) {
		t.Fatalf("expected ErrPatchContextMismatch on ambiguous fuzzy relocation, got: %v", err)
	}
	if after, _ := os.ReadFile(filepath.Join(repoDir, "dup.txt")); string(after) != dup {
		t.Fatalf("dup.txt was modified despite ambiguous failure")
	}

	// 4. Under-counted modify hunk (@@ -1,1 +1,1 @@ with 3 old / 4 new body lines) recalculates and applies cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, "under_mod.txt"), []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	underModPatch := strings.Join([]string{
		"diff --git a/under_mod.txt b/under_mod.txt",
		"--- a/under_mod.txt",
		"+++ b/under_mod.txt",
		"@@ -1,1 +1,1 @@",
		" a",
		"-b",
		"+B1",
		"+B2",
		" c",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, underModPatch, false); err != nil {
		t.Fatalf("under-counted modify ApplyPatch failed: %v", err)
	}
	gotUnderMod, err := os.ReadFile(filepath.Join(repoDir, "under_mod.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotUnderMod) != "a\nB1\nB2\nc\n" {
		t.Fatalf("unexpected under_mod.txt content: %q", string(gotUnderMod))
	}

	// 5. Omitted single-line count header (@@ -1 +1 @@) with multi-line body recalculates and applies cleanly.
	if err := os.WriteFile(filepath.Join(repoDir, "omitted_count.txt"), []byte("x\ny\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	omittedCountPatch := strings.Join([]string{
		"diff --git a/omitted_count.txt b/omitted_count.txt",
		"--- a/omitted_count.txt",
		"+++ b/omitted_count.txt",
		"@@ -1 +1 @@",
		" x",
		"-y",
		"+Y1",
		"+Y2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, omittedCountPatch, false); err != nil {
		t.Fatalf("omitted-count ApplyPatch failed: %v", err)
	}
	gotOmitted, err := os.ReadFile(filepath.Join(repoDir, "omitted_count.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOmitted) != "x\nY1\nY2\n" {
		t.Fatalf("unexpected omitted_count.txt content: %q", string(gotOmitted))
	}

	// 6. Under-counted create hunk (@@ -0,0 +1 @@ with 2 added lines) and under-counted delete hunk (@@ -1,1 +0,1 @@ with 2 deleted lines).
	if err := os.WriteFile(filepath.Join(repoDir, "deleted_under.txt"), []byte("d1\nd2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	createDeletePatch := strings.Join([]string{
		"diff --git a/created_under.txt b/created_under.txt",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/created_under.txt",
		"@@ -0,0 +1 @@",
		"+c1",
		"+c2",
		"diff --git a/deleted_under.txt b/deleted_under.txt",
		"deleted file mode 100644",
		"--- a/deleted_under.txt",
		"+++ /dev/null",
		"@@ -1,1 +0,1 @@",
		"-d1",
		"-d2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, createDeletePatch, false); err != nil {
		t.Fatalf("under-counted create/delete ApplyPatch failed: %v", err)
	}
	gotCreated, err := os.ReadFile(filepath.Join(repoDir, "created_under.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotCreated) != "c1\nc2\n" {
		t.Fatalf("unexpected created_under.txt content: %q", string(gotCreated))
	}
	if _, err := os.Stat(filepath.Join(repoDir, "deleted_under.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected deleted_under.txt to be removed, stat err=%v", err)
	}
}

func TestEditFileMultiFileAtomicCreateModifyDeleteAndDryRun(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n\nconst v = \"old\"\nconst tag = \"a\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "obsolete.txt"), []byte("bye\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	ops := []EditFileOperation{
		{
			Path:      "main.go",
			Operation: "modify",
			Edits: []TextEdit{
				{Target: `const v = "old"`, Replacement: `const v = "new"`},
				{Target: `const tag = "a"`, Replacement: `const tag = "b"`},
			},
		},
		{
			Path:      "nested/created.txt",
			Operation: "create",
			Content:   "line1\nline2\n",
		},
		{
			Path:      "obsolete.txt",
			Operation: "delete",
		},
	}

	// Dry-run validates without mutating disk (create, modify, and delete must all be no-ops).
	origMainBytes, err := os.ReadFile(filepath.Join(repoDir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	origObsBytes, err := os.ReadFile(filepath.Join(repoDir, "obsolete.txt"))
	if err != nil {
		t.Fatal(err)
	}
	dryRes, err := svc.EditFile(alias, ops, true)
	if err != nil {
		t.Fatalf("EditFile dry_run failed: %v", err)
	}
	if !dryRes.DryRun || len(dryRes.Files) != 3 || dryRes.TotalEdits != 2 {
		t.Fatalf("unexpected dry_run result: %+v", dryRes)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "nested", "created.txt")); !os.IsNotExist(err) {
		t.Fatal("dry_run unexpectedly created nested/created.txt")
	}
	if _, err := os.Stat(filepath.Join(repoDir, "nested")); !os.IsNotExist(err) {
		t.Fatal("dry_run unexpectedly created parent directory nested/")
	}
	if gotMainDry, err := os.ReadFile(filepath.Join(repoDir, "main.go")); err != nil || string(gotMainDry) != string(origMainBytes) {
		t.Fatalf("dry_run unexpectedly mutated main.go: got=%q err=%v", string(gotMainDry), err)
	}
	if gotObsDry, err := os.ReadFile(filepath.Join(repoDir, "obsolete.txt")); err != nil || string(gotObsDry) != string(origObsBytes) {
		t.Fatalf("dry_run unexpectedly mutated or deleted obsolete.txt: got=%q err=%v", string(gotObsDry), err)
	}

	// Real commit applies all operations and preserves file mode.
	res, err := svc.EditFile(alias, ops, false)
	if err != nil {
		t.Fatalf("EditFile commit failed: %v", err)
	}
	if res.DryRun || len(res.Files) != 3 || res.TotalEdits != 2 {
		t.Fatalf("unexpected commit result: %+v", res)
	}
	gotMain, err := os.ReadFile(filepath.Join(repoDir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotMain) != "package main\n\nconst v = \"new\"\nconst tag = \"b\"\n" {
		t.Fatalf("unexpected main.go content: %q", string(gotMain))
	}
	st, err := os.Stat(filepath.Join(repoDir, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable permission preserved on main.go, got %o", st.Mode().Perm())
	}
	if gotCreated, err := os.ReadFile(filepath.Join(repoDir, "nested", "created.txt")); err != nil || string(gotCreated) != "line1\nline2\n" {
		t.Fatalf("unexpected created.txt: %q err=%v", string(gotCreated), err)
	}
	if _, err := os.Stat(filepath.Join(repoDir, "obsolete.txt")); !os.IsNotExist(err) {
		t.Fatal("expected obsolete.txt to be deleted")
	}
}

func TestEditFileUniquenessReplaceAllAtomicRollbackAndSecurity(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "dup.txt"), []byte("foo\nbar\nfoo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "clean.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Ambiguous target with replace_all=false fails closed AND does not touch clean.txt.
	_, err := svc.EditFile(alias, []EditFileOperation{
		{
			Path:      "clean.txt",
			Operation: "modify",
			Edits:     []TextEdit{{Target: "keep", Replacement: "changed"}},
		},
		{
			Path:      "dup.txt",
			Operation: "modify",
			Edits:     []TextEdit{{Target: "foo", Replacement: "baz"}},
		},
	}, false)
	if !errors.Is(err, ErrPatchContextMismatch) {
		t.Fatalf("expected ErrPatchContextMismatch for ambiguous target, got: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "clean.txt")); string(got) != "keep\n" {
		t.Fatalf("clean.txt was mutated despite second-file failure: %q", string(got))
	}

	// 2. replace_all=true replaces all occurrences.
	res, err := svc.EditFile(alias, []EditFileOperation{
		{
			Path:      "dup.txt",
			Operation: "modify",
			Edits:     []TextEdit{{Target: "foo", Replacement: "baz", ReplaceAll: true}},
		},
	}, false)
	if err != nil {
		t.Fatalf("replace_all failed: %v", err)
	}
	if res.TotalEdits != 2 {
		t.Fatalf("TotalEdits = %d, want 2", res.TotalEdits)
	}
	if got, _ := os.ReadFile(filepath.Join(repoDir, "dup.txt")); string(got) != "baz\nbar\nbaz\n" {
		t.Fatalf("unexpected dup.txt after replace_all: %q", string(got))
	}

	// 3. Symlink escape, .git/ metadata, sibling traversal, and duplicate path all fail closed without mutating protected targets.
	outside := filepath.Join(root, "outside-secret.txt")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	siblingSecret := filepath.Join(filepath.Dir(repoDir), "outside-secret.txt")
	if err := os.WriteFile(siblingSecret, []byte("sibling-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(siblingSecret) })
	if err := os.Symlink(outside, filepath.Join(repoDir, "escape.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitConfigPath := filepath.Join(repoDir, ".git", "config")
	if err := os.WriteFile(gitConfigPath, []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		ops  []EditFileOperation
		want error
	}{
		{
			name: "symlink_escape",
			ops:  []EditFileOperation{{Path: "escape.txt", Operation: "modify", Edits: []TextEdit{{Target: "secret", Replacement: "pwned"}}}},
			want: ErrPatchPolicyBlocked,
		},
		{
			name: "git_metadata",
			ops:  []EditFileOperation{{Path: ".git/config", Operation: "modify", Edits: []TextEdit{{Target: "[core]", Replacement: "[evil]"}}}},
			want: ErrPatchPolicyBlocked,
		},
		{
			name: "traversal",
			ops:  []EditFileOperation{{Path: "../outside-secret.txt", Operation: "delete"}},
			want: ErrPatchPolicyBlocked,
		},
		{
			name: "case_insensitive_duplicate",
			ops: []EditFileOperation{
				{Path: "A.txt", Operation: "create", Content: "1"},
				{Path: "a.txt", Operation: "create", Content: "2"},
			},
			want: ErrPatchInvalidInput,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.EditFile(alias, tc.ops, false); !errors.Is(err, tc.want) {
				t.Fatalf("%s: got err=%v, want errors.Is(_, %v)", tc.name, err, tc.want)
			}
			if got, err := os.ReadFile(outside); err != nil || string(got) != "secret\n" {
				t.Fatalf("%s: outside symlink target mutated: got=%q err=%v", tc.name, string(got), err)
			}
			if got, err := os.ReadFile(siblingSecret); err != nil || string(got) != "sibling-secret\n" {
				t.Fatalf("%s: sibling traversal target mutated: got=%q err=%v", tc.name, string(got), err)
			}
			if got, err := os.ReadFile(gitConfigPath); err != nil || string(got) != "[core]\n" {
				t.Fatalf("%s: .git/config mutated: got=%q err=%v", tc.name, string(got), err)
			}
		})
	}
}

func TestApplyPatchHunkBodyDashPlusAndZeroContextEOFDelete(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. Deleting "-- old" immediately followed by adding "++ new" inside a hunk body
	// must not be misread as a "--- "/"+++ " file-header boundary by normalizeHunkHeaderCounts.
	if err := os.WriteFile(filepath.Join(repoDir, "sql.txt"), []byte("header\n-- old\nfooter\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	dashPlusPatch := strings.Join([]string{
		"diff --git a/sql.txt b/sql.txt",
		"--- a/sql.txt",
		"+++ b/sql.txt",
		"@@ -1,9 +1,9 @@",
		" header",
		"--- old",
		"+++ new",
		" footer",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, dashPlusPatch, false); err != nil {
		t.Fatalf("ApplyPatch failed on --- / +++ body lines: %v", err)
	}
	gotSQL, err := os.ReadFile(filepath.Join(repoDir, "sql.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotSQL) != "header\n++ new\nfooter\n" {
		t.Fatalf("unexpected sql.txt content: %q", string(gotSQL))
	}

	// 2. Zero-context deletion of the last line on a file without trailing newline
	// must preserve the surviving preceding line's trailing LF ("a\n", not "a").
	if err := os.WriteFile(filepath.Join(repoDir, "noeol.txt"), []byte("a\nb"), 0o644); err != nil {
		t.Fatal(err)
	}
	eofDeletePatch := strings.Join([]string{
		"diff --git a/noeol.txt b/noeol.txt",
		"--- a/noeol.txt",
		"+++ b/noeol.txt",
		"@@ -2,1 +2,0 @@",
		"-b",
		`\ No newline at end of file`,
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, eofDeletePatch, false); err != nil {
		t.Fatalf("ApplyPatch zero-context EOF delete failed: %v", err)
	}
	gotNoEOL, err := os.ReadFile(filepath.Join(repoDir, "noeol.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotNoEOL) != "a\n" {
		t.Fatalf("expected surviving line trailing LF %q, got %q", "a\n", string(gotNoEOL))
	}
}

func TestEditFileEdgeCasesBudgetsAndLineStats(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})
	if err := os.WriteFile(filepath.Join(repoDir, "existing.txt"), []byte("a\nb\nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Line-count summary accuracy: replacing "a\nb" with "a" removes 1 line and adds 0.
	res, err := svc.EditFile(alias, []EditFileOperation{
		{
			Path:      "existing.txt",
			Operation: "modify",
			Edits:     []TextEdit{{Target: "a\nb", Replacement: "a"}},
		},
	}, false)
	if err != nil {
		t.Fatalf("EditFile modify failed: %v", err)
	}
	if res.TotalAdded != 0 || res.TotalRemoved != 1 {
		t.Fatalf("line stats mismatch: added=%d removed=%d, want added=0 removed=1", res.TotalAdded, res.TotalRemoved)
	}

	// 2. Input validation edge cases: empty path, invalid op, create-existing, delete-missing.
	for _, tc := range []struct {
		name string
		ops  []EditFileOperation
		want error
	}{
		{
			name: "empty_path",
			ops:  []EditFileOperation{{Path: "", Operation: "create", Content: "x"}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "invalid_operation",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "rename"}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "create_existing",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "create", Content: "x"}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "delete_missing",
			ops:  []EditFileOperation{{Path: "missing.txt", Operation: "delete"}},
			want: os.ErrNotExist,
		},
		{
			name: "empty_edit_target",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "modify", Edits: []TextEdit{{Target: "", Replacement: "x"}}}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "create_with_edits",
			ops:  []EditFileOperation{{Path: "brand_new.txt", Operation: "create", Content: "hi", Edits: []TextEdit{{Target: "a", Replacement: "b"}}}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "delete_with_edits",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "delete", Edits: []TextEdit{{Target: "a", Replacement: "b"}}}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "delete_with_content",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "delete", Content: "nope"}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "modify_with_content",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "modify", Content: "nope", Edits: []TextEdit{{Target: "a", Replacement: "b"}}}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "modify_without_edits",
			ops:  []EditFileOperation{{Path: "existing.txt", Operation: "modify"}},
			want: ErrPatchInvalidInput,
		},
		{
			name: "create_exceeds_payload_cap",
			ops:  []EditFileOperation{{Path: "huge_new.txt", Operation: "create", Content: strings.Repeat("z", MaxEditFilePayloadBytes+1)}},
			want: ErrPatchInvalidInput,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.EditFile(alias, tc.ops, false); !errors.Is(err, tc.want) {
				t.Fatalf("%s: got err=%v, want errors.Is(_, %v)", tc.name, err, tc.want)
			}
		})
	}

	// 2b. Genuine per-file MaxPatchFileBytes enforcement on modify (tiny payload below MaxEditFilePayloadBytes
	// pushing a directly seeded near-limit file past MaxPatchFileBytes).
	nearLimitPath := filepath.Join(repoDir, "near_limit.txt")
	nearLimitContent := strings.Repeat("a", MaxPatchFileBytes-1) + "X"
	if err := os.WriteFile(nearLimitPath, []byte(nearLimitContent), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EditFile(alias, []EditFileOperation{
		{Path: "near_limit.txt", Operation: "modify", Edits: []TextEdit{{Target: "X", Replacement: "XX"}}},
	}, false); !errors.Is(err, ErrPatchInvalidInput) || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected MaxPatchFileBytes rejection on near-limit modify, got: %v", err)
	}
	st, err := os.Stat(nearLimitPath)
	if err != nil {
		t.Fatalf("stat near_limit.txt after rejected modify failed: %v", err)
	}
	if st.Size() != int64(MaxPatchFileBytes) {
		t.Fatalf("near_limit.txt unexpectedly mutated: size=%d, want %d", st.Size(), MaxPatchFileBytes)
	}

	// 2c. Top-level work_dir authorization and batch-size guards in Service.EditFile.
	if err := os.MkdirAll(filepath.Join(repoDir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitCfg := filepath.Join(repoDir, ".git", "config")
	if err := os.WriteFile(gitCfg, []byte("[core]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideDir := t.TempDir()
	outsideMarker := filepath.Join(outsideDir, "marker.txt")
	if err := os.WriteFile(outsideMarker, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideDir, filepath.Join(repoDir, "sym_dir")); err != nil {
		t.Fatal(err)
	}
	tooManyOps := make([]EditFileOperation, MaxPatchFiles+1)
	for i := range tooManyOps {
		tooManyOps[i] = EditFileOperation{
			Path:      fmt.Sprintf("batch_%03d.txt", i),
			Operation: "create",
			Content:   "x\n",
		}
	}
	singleOp := []EditFileOperation{{
		Path:      "existing.txt",
		Operation: "modify",
		Edits:     []TextEdit{{Target: "a", Replacement: "b"}},
	}}
	origExisting, err := os.ReadFile(filepath.Join(repoDir, "existing.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		workDir string
		ops     []EditFileOperation
		want    error
	}{
		{name: "empty_ops", workDir: alias, ops: nil, want: ErrPatchInvalidInput},
		{name: "exceeds_max_patch_files", workDir: alias, ops: tooManyOps, want: ErrPatchInvalidInput},
		{name: "empty_work_dir", workDir: "", ops: singleOp, want: ErrPatchInvalidInput},
		{name: "non_repo_parent_work_dir", workDir: "github.com/org", ops: singleOp, want: ErrPatchInvalidInput},
		{name: "unlisted_repo_work_dir", workDir: "github.com/org/unlisted", ops: singleOp, want: ErrPatchPolicyBlocked},
		{name: "git_metadata_work_dir", workDir: alias + "/.git", ops: []EditFileOperation{{Path: "config", Operation: "modify", Edits: []TextEdit{{Target: "[core]", Replacement: "[evil]"}}}}, want: ErrPatchPolicyBlocked},
		{name: "symlinked_work_dir", workDir: alias + "/sym_dir", ops: []EditFileOperation{{Path: "marker.txt", Operation: "modify", Edits: []TextEdit{{Target: "keep", Replacement: "pwned"}}}}, want: ErrPatchPolicyBlocked},
		{name: "file_as_work_dir", workDir: alias + "/existing.txt", ops: singleOp, want: ErrPatchInvalidInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.EditFile(tc.workDir, tc.ops, false); !errors.Is(err, tc.want) {
				t.Fatalf("%s: got err=%v, want errors.Is(_, %v)", tc.name, err, tc.want)
			}
			if got, err := os.ReadFile(filepath.Join(repoDir, "existing.txt")); err != nil || string(got) != string(origExisting) {
				t.Fatalf("%s: existing.txt unexpectedly mutated: got=%q err=%v", tc.name, string(got), err)
			}
			if got, err := os.ReadFile(gitCfg); err != nil || string(got) != "[core]\n" {
				t.Fatalf("%s: .git/config unexpectedly mutated: got=%q err=%v", tc.name, string(got), err)
			}
			if got, err := os.ReadFile(outsideMarker); err != nil || string(got) != "keep\n" {
				t.Fatalf("%s: outside symlink dir file unexpectedly mutated: got=%q err=%v", tc.name, string(got), err)
			}
			if _, err := os.Stat(filepath.Join(repoDir, "batch_000.txt")); !os.IsNotExist(err) {
				t.Fatalf("%s: batch_000.txt unexpectedly created", tc.name)
			}
		})
	}

	// 3. Aggregate payload cap, per-file edit cap, and aggregate edit cap fail closed.
	bigChunk := strings.Repeat("x", MaxEditFilePayloadBytes/2+1024)
	if _, err := svc.EditFile(alias, []EditFileOperation{
		{Path: "big1.txt", Operation: "create", Content: bigChunk},
		{Path: "big2.txt", Operation: "create", Content: bigChunk},
	}, true); !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("expected aggregate payload rejection, got: %v", err)
	}

	tooManyEdits := make([]TextEdit, MaxEditFileEditsPerFile+1)
	for i := range tooManyEdits {
		tooManyEdits[i] = TextEdit{Target: "a", Replacement: "a"}
	}
	if _, err := svc.EditFile(alias, []EditFileOperation{
		{Path: "existing.txt", Operation: "modify", Edits: tooManyEdits},
	}, true); !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("expected per-file edit count rejection, got: %v", err)
	}

	perFileOK := make([]TextEdit, 70)
	for i := range perFileOK {
		perFileOK[i] = TextEdit{Target: "a", Replacement: "a"}
	}
	if _, err := svc.EditFile(alias, []EditFileOperation{
		{Path: "agg1.txt", Operation: "modify", Edits: perFileOK},
		{Path: "agg2.txt", Operation: "modify", Edits: perFileOK},
		{Path: "agg3.txt", Operation: "modify", Edits: perFileOK},
	}, true); !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("expected aggregate edit count rejection (> %d total edits), got: %v", MaxEditFileTotalEdits, err)
	}
}

func TestPatchAndEditFileCPUAmplificationGuards(t *testing.T) {
	svc, repoDir, alias := setupPatchTestRepo(t, []string{"github.com/org/demo"})

	// 1. normalizeHunkHeaderCounts must stay O(n) on long runs of bare empty lines.
	const emptyRun = 50000
	var sb strings.Builder
	sb.WriteString("diff --git a/empty.txt b/empty.txt\n--- a/empty.txt\n+++ b/empty.txt\n@@ -1,1 +1,1 @@\n")
	sb.WriteString(strings.Repeat("\n", emptyRun))
	sb.WriteString(" tail\n")
	normalized := normalizeHunkHeaderCounts(sb.String())
	wantHeader := fmt.Sprintf("@@ -1,%d +1,%d @@", emptyRun+1, emptyRun+1)
	if !strings.Contains(normalized, wantHeader) {
		t.Fatalf("expected recalculated header %q in normalized output", wantHeader)
	}

	// 2. MaxPatchHunksPerFile rejects patches with excessive hunk counts fail-closed.
	var hunkSB strings.Builder
	hunkSB.WriteString("diff --git a/many.txt b/many.txt\n--- a/many.txt\n+++ b/many.txt\n")
	for i := 0; i < MaxPatchHunksPerFile+1; i++ {
		fmt.Fprintf(&hunkSB, "@@ -%d,1 +%d,1 @@\n-a\n+b\n", i+1, i+1)
	}
	if _, err := svc.ApplyPatch(alias, hunkSB.String(), true); !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("expected MaxPatchHunksPerFile rejection, got: %v", err)
	}

	// 2b. MaxPatchTotalHunks rejects multi-file patches whose combined hunks exceed the aggregate cap
	// (each file stays below MaxPatchHunksPerFile) and allows dry-run at exactly MaxPatchTotalHunks.
	const hunksPerMultiFile = 25
	fullFiles := MaxPatchTotalHunks / hunksPerMultiFile
	remainder := MaxPatchTotalHunks % hunksPerMultiFile
	var exactSB strings.Builder
	for f := 0; f < fullFiles; f++ {
		name := fmt.Sprintf("total_hunks_%02d.txt", f)
		var content strings.Builder
		fmt.Fprintf(&exactSB, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n", name, name, name, name)
		for h := 0; h < hunksPerMultiFile; h++ {
			lineNum := h + 1
			fmt.Fprintf(&content, "old-%d-%d\n", f, h)
			fmt.Fprintf(&exactSB, "@@ -%d,1 +%d,1 @@\n-old-%d-%d\n+new-%d-%d\n", lineNum, lineNum, f, h, f, h)
		}
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(content.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if remainder > 0 {
		name := "total_hunks_rem.txt"
		var content strings.Builder
		fmt.Fprintf(&exactSB, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n", name, name, name, name)
		for h := 0; h < remainder; h++ {
			lineNum := h + 1
			fmt.Fprintf(&content, "rem-old-%d\n", h)
			fmt.Fprintf(&exactSB, "@@ -%d,1 +%d,1 @@\n-rem-old-%d\n+rem-new-%d\n", lineNum, lineNum, h, h)
		}
		if err := os.WriteFile(filepath.Join(repoDir, name), []byte(content.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := svc.ApplyPatch(alias, exactSB.String(), true); err != nil {
		t.Fatalf("expected dry-run success at exact MaxPatchTotalHunks (%d), got: %v", MaxPatchTotalHunks, err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "total_hunks_extra.txt"), []byte("extra-old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	exceedPatch := exactSB.String() + "diff --git a/total_hunks_extra.txt b/total_hunks_extra.txt\n--- a/total_hunks_extra.txt\n+++ b/total_hunks_extra.txt\n@@ -1,1 +1,1 @@\n-extra-old\n+extra-new\n"
	if _, err := svc.ApplyPatch(alias, exceedPatch, true); !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("expected MaxPatchTotalHunks rejection for %d hunks, got: %v", MaxPatchTotalHunks+1, err)
	}

	// 3. edit_file replace_all projected-size guard prevents memory amplification past MaxPatchFileBytes.
	if err := os.WriteFile(filepath.Join(repoDir, "amp.txt"), []byte(strings.Repeat("a", 40000)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.EditFile(alias, []EditFileOperation{
		{
			Path:      "amp.txt",
			Operation: "modify",
			Edits: []TextEdit{{
				Target:      "a",
				Replacement: strings.Repeat("b", 200),
				ReplaceAll:  true,
			}},
		},
	}, true); !errors.Is(err, ErrPatchInvalidInput) {
		t.Fatalf("expected replace_all file-size amplification rejection, got: %v", err)
	}

	// 4. Periodic file with a long near-matching oldSeq must stay O(N+M) via KMP.
	periodicOrig := strings.Repeat("a\nb\n", 20000)
	if err := os.WriteFile(filepath.Join(repoDir, "periodic.txt"), []byte(periodicOrig), 0o644); err != nil {
		t.Fatal(err)
	}
	var periodicPatch strings.Builder
	periodicPatch.WriteString("diff --git a/periodic.txt b/periodic.txt\n--- a/periodic.txt\n+++ b/periodic.txt\n@@ -10,5001 +10,5001 @@\n")
	for i := 0; i < 2500; i++ {
		periodicPatch.WriteString(" a\n b\n")
	}
	periodicPatch.WriteString("-never_matches\n+replacement\n")
	if _, err := svc.ApplyPatch(alias, periodicPatch.String(), true); !errors.Is(err, ErrPatchContextMismatch) {
		t.Fatalf("expected ErrPatchContextMismatch for periodic near-match, got: %v", err)
	} else if strings.Contains(err.Error(), "budget") {
		t.Fatalf("periodic KMP search unexpectedly hit comparison budget instead of completing linearly: %v", err)
	}
	// Direct findHunkMatchesKMP checks: linear completion on periodic input + genuine budget-exhaustion path.
	periodicLines, _ := splitLines([]byte(periodicOrig))
	periodicPattern := make([]string, 0, 5001)
	for i := 0; i < 2500; i++ {
		periodicPattern = append(periodicPattern, "a", "b")
	}
	periodicPattern = append(periodicPattern, "never_matches")
	linearBudget := 200_000
	if matches, exceeded := findHunkMatchesKMP(periodicLines, 0, periodicPattern, 2, &linearBudget); exceeded || len(matches) != 0 || linearBudget <= 0 {
		t.Fatalf("expected linear KMP completion with remaining budget, got matches=%v exceeded=%v remaining=%d", matches, exceeded, linearBudget)
	}
	tinyBudget := 10
	if _, exceeded := findHunkMatchesKMP(periodicLines, 0, periodicPattern, 2, &tinyBudget); !exceeded {
		t.Fatalf("expected findHunkMatchesKMP to report budgetExceeded=true with tinyBudget=10")
	}

	// 5. "--- "/"+++ " body lines at end-of-hunk before another @@ hunk and at EOF without trailing newline.
	if err := os.WriteFile(filepath.Join(repoDir, "multi_dash.txt"), []byte("top\n-- old1\nmid\n-- old2"), 0o644); err != nil {
		t.Fatal(err)
	}
	multiDashPatch := strings.Join([]string{
		"diff --git a/multi_dash.txt b/multi_dash.txt",
		"--- a/multi_dash.txt",
		"+++ b/multi_dash.txt",
		"@@ -1,2 +1,2 @@",
		" top",
		"--- old1",
		"+++ new1",
		"@@ -3,2 +3,2 @@",
		" mid",
		"--- old2",
		`\ No newline at end of file`,
		"+++ new2",
		`\ No newline at end of file`,
	}, "\n")
	if _, err := svc.ApplyPatch(alias, multiDashPatch, false); err != nil {
		t.Fatalf("ApplyPatch failed on end-of-hunk ---/+++ before @@ and EOF: %v", err)
	}
	gotMulti, err := os.ReadFile(filepath.Join(repoDir, "multi_dash.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotMulti) != "top\n++ new1\nmid\n++ new2" {
		t.Fatalf("unexpected multi_dash.txt content: %q", string(gotMulti))
	}

	// 6. Miscounted diff --git hunk containing an ambiguous ---/+++ pair aborts normalization fail-closed (validly counted hunks succeed via strict go-gitdiff in case 5).
	if err := os.WriteFile(filepath.Join(repoDir, "miscount_dash.txt"), []byte("top\n-- old1\nmid\n-- old2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	miscountDashPatch := strings.Join([]string{
		"diff --git a/miscount_dash.txt b/miscount_dash.txt",
		"--- a/miscount_dash.txt",
		"+++ b/miscount_dash.txt",
		"@@ -1,9 +1,9 @@",
		" top",
		"--- old1",
		"+++ new1",
		"@@ -3,9 +3,9 @@",
		" mid",
		"--- old2",
		"+++ new2",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, miscountDashPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for miscounted hunk containing ambiguous ---/+++, got: %v", err)
	}

	// 7. Zero-context stale hunk must fail closed instead of fuzzy-relocating to an unrelated unique line.
	if err := os.WriteFile(filepath.Join(repoDir, "zero_ctx.txt"), []byte("line1\nfoo\nline3\nline4\nchanged\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	zeroCtxStalePatch := strings.Join([]string{
		"diff --git a/zero_ctx.txt b/zero_ctx.txt",
		"--- a/zero_ctx.txt",
		"+++ b/zero_ctx.txt",
		"@@ -5,1 +5,1 @@",
		"-foo",
		"+bar",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, zeroCtxStalePatch, false); !errors.Is(err, ErrPatchContextMismatch) {
		t.Fatalf("expected ErrPatchContextMismatch for zero-context stale hunk, got: %v", err)
	}
	gotZeroCtx, err := os.ReadFile(filepath.Join(repoDir, "zero_ctx.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotZeroCtx) != "line1\nfoo\nline3\nline4\nchanged\n" {
		t.Fatalf("zero_ctx.txt was unexpectedly modified: %q", string(gotZeroCtx))
	}

	// 8. Miscounted plain diff -u hunk followed by a truncated/header-only second file section aborts normalization and fails with ErrPatchParse.
	if err := os.WriteFile(filepath.Join(repoDir, "plain_a.txt"), []byte("one\ntwo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	truncatedPlainPatch := strings.Join([]string{
		"--- a/plain_a.txt",
		"+++ b/plain_a.txt",
		"@@ -1,9 +1,9 @@",
		" one",
		"-two",
		"+TWO",
		"--- a/plain_b.txt",
		"+++ b/plain_b.txt",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, truncatedPlainPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for truncated plain diff -u second file header, got: %v", err)
	}

	// 9. edit_file replace_all with multiple matches on the same line reports true line diff count (1 added / 1 removed).
	if err := os.WriteFile(filepath.Join(repoDir, "same_line.txt"), []byte("keep\nfoo foo foo\nkeep2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := svc.EditFile(alias, []EditFileOperation{{
		Path:      "same_line.txt",
		Operation: "modify",
		Edits:     []TextEdit{{Target: "foo", Replacement: "bar", ReplaceAll: true}},
	}}, false)
	if err != nil {
		t.Fatalf("EditFile same_line replace_all failed: %v", err)
	}
	if res.TotalEdits != 3 || res.TotalAdded != 1 || res.TotalRemoved != 1 {
		t.Fatalf("unexpected same_line stats: applied=%d added=%d removed=%d (want 3, 1, 1)",
			res.TotalEdits, res.TotalAdded, res.TotalRemoved)
	}

	// 10. Multi-hunk patch with a trailing bare-empty context line before @@ plus a miscounted second hunk preserves the empty context count.
	if err := os.WriteFile(filepath.Join(repoDir, "bare_trail.txt"), []byte("h1\n\nh2\nh3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bareTrailPatch := strings.Join([]string{
		"diff --git a/bare_trail.txt b/bare_trail.txt",
		"--- a/bare_trail.txt",
		"+++ b/bare_trail.txt",
		"@@ -1,2 +1,2 @@",
		"-h1",
		"+H1",
		"",
		"@@ -3,9 +3,9 @@",
		" h2",
		"-h3",
		"+H3",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, bareTrailPatch, false); err != nil {
		t.Fatalf("ApplyPatch failed on multi-hunk trailing bare-empty context line: %v", err)
	}
	gotBareTrail, err := os.ReadFile(filepath.Join(repoDir, "bare_trail.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBareTrail) != "H1\n\nh2\nH3\n" {
		t.Fatalf("unexpected bare_trail.txt content: %q", string(gotBareTrail))
	}

	// 11. edit_file rejects cross-operation file/directory hierarchy collisions in dry_run and commit.
	for _, tc := range []struct {
		name string
		ops  []EditFileOperation
	}{
		{
			name: "file_then_child",
			ops: []EditFileOperation{
				{Path: "hier_a", Operation: "create", Content: "x"},
				{Path: "hier_a/child.txt", Operation: "create", Content: "y"},
			},
		},
		{
			name: "child_then_file",
			ops: []EditFileOperation{
				{Path: "hier_b/child.txt", Operation: "create", Content: "y"},
				{Path: "hier_b", Operation: "create", Content: "x"},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := svc.EditFile(alias, tc.ops, true); !errors.Is(err, ErrPatchInvalidInput) {
				t.Fatalf("%s dry_run: got err=%v, want ErrPatchInvalidInput", tc.name, err)
			}
			if _, err := svc.EditFile(alias, tc.ops, false); !errors.Is(err, ErrPatchInvalidInput) {
				t.Fatalf("%s commit: got err=%v, want ErrPatchInvalidInput", tc.name, err)
			}
		})
	}

	// 12. diffContentLines returns exact counts on small diffs and takes the bounded fallback on huge diffs
	// (half the lines are shared so exact Myers diff would be 2000/2000, whereas fallback returns 4000/4000).
	oldSmall := []byte("c0\nold1\nc2\nold3\nc4\n")
	newSmall := []byte("c0\nnew1\nc2\nnew3\nc4\n")
	if addedSmall, removedSmall := diffContentLines(oldSmall, newSmall); addedSmall != 2 || removedSmall != 2 {
		t.Fatalf("unexpected exact small diffContentLines result: added=%d removed=%d (want 2, 2)", addedSmall, removedSmall)
	}
	oldBig := make([]byte, 0, 200000)
	newBig := make([]byte, 0, 200000)
	for i := 0; i < 4000; i++ {
		if i%2 == 0 {
			line := fmt.Sprintf("common-%d\n", i)
			oldBig = append(oldBig, line...)
			newBig = append(newBig, line...)
		} else {
			oldBig = append(oldBig, fmt.Sprintf("old-%d\n", i)...)
			newBig = append(newBig, fmt.Sprintf("new-%d\n", i)...)
		}
	}
	// Strip shared first/last line only affects i=0; remaining oldMid/newMid are 3999 lines (exact diff=2000/2000, fallback=3999/3999).
	addedBig, removedBig := diffContentLines(oldBig, newBig)
	if addedBig != 3999 || removedBig != 3999 {
		t.Fatalf("expected bounded fallback diffContentLines result (3999, 3999) rather than exact (2000, 2000); got added=%d removed=%d", addedBig, removedBig)
	}

	// 13. Miscounted plain diff -u hunk containing "--- "/"+++ " body lines followed by @@ aborts normalization fail-closed without touching any file.
	if err := os.WriteFile(filepath.Join(repoDir, "plain_src.txt"), []byte("top\n-- other.txt\nmid\nold\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "other.txt"), []byte("mid\nold\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ambiguousPlainBodyPatch := strings.Join([]string{
		"--- a/plain_src.txt",
		"+++ b/plain_src.txt",
		"@@ -1,9 +1,9 @@",
		" top",
		"--- other.txt",
		"+++ other.txt",
		"@@ -1,2 +1,2 @@",
		" mid",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, ambiguousPlainBodyPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for ambiguous plain diff -u ---/+++ before @@, got: %v", err)
	}
	gotOther, err := os.ReadFile(filepath.Join(repoDir, "other.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOther) != "mid\nold\n" {
		t.Fatalf("other.txt was unexpectedly modified: %q", string(gotOther))
	}

	// 14. Mixed patch: git diff section followed by an ambiguous plain diff -u section resets inGitDiff and fails closed with ErrPatchParse.
	if err := os.WriteFile(filepath.Join(repoDir, "mix_git.txt"), []byte("g1\ng2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mixedGitThenPlainPatch := strings.Join([]string{
		"diff --git a/mix_git.txt b/mix_git.txt",
		"--- a/mix_git.txt",
		"+++ b/mix_git.txt",
		"@@ -1,2 +1,2 @@",
		" g1",
		"-g2",
		"+G2",
		"non-diff-separator",
		"--- a/plain_src.txt",
		"+++ b/plain_src.txt",
		"@@ -1,9 +1,9 @@",
		" top",
		"--- other.txt",
		"+++ other.txt",
		"@@ -1,2 +1,2 @@",
		" mid",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mixedGitThenPlainPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for mixed git + ambiguous plain diff -u patch, got: %v", err)
	}
	gotOther2, err := os.ReadFile(filepath.Join(repoDir, "other.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOther2) != "mid\nold\n" {
		t.Fatalf("other.txt was unexpectedly modified by mixed patch: %q", string(gotOther2))
	}

	// 15. Mixed patch: complete diff --git hunk immediately followed (no separator) by a plain diff -u section aborts fail-closed.
	mixedNoSepPatch := strings.Join([]string{
		"diff --git a/mix_git.txt b/mix_git.txt",
		"--- a/mix_git.txt",
		"+++ b/mix_git.txt",
		"@@ -1,2 +1,2 @@",
		" g1",
		"-g2",
		"+G2",
		"--- plain_src.txt",
		"+++ plain_src.txt",
		"@@ -1,9 +1,9 @@",
		" top",
		"--- other.txt",
		"+++ other.txt",
		"@@ -1,2 +1,2 @@",
		" mid",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mixedNoSepPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for mixed git + plain diff -u without separator, got: %v", err)
	}
	gotOther3, err := os.ReadFile(filepath.Join(repoDir, "other.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOther3) != "mid\nold\n" {
		t.Fatalf("other.txt was unexpectedly modified by no-sep mixed patch: %q", string(gotOther3))
	}

	// 16. Mixed patch: metadata-only diff --git section followed by a plain diff -u section aborts fail-closed.
	mixedMetaGitPatch := strings.Join([]string{
		"diff --git a/empty_meta.txt b/empty_meta.txt",
		"new file mode 100644",
		"index 0000000..e69de29",
		"--- a/plain_src.txt",
		"+++ b/plain_src.txt",
		"@@ -1,9 +1,9 @@",
		" top",
		"--- other.txt",
		"+++ other.txt",
		"@@ -1,2 +1,2 @@",
		" mid",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, mixedMetaGitPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for metadata-only git + plain diff -u patch, got: %v", err)
	}
	gotOther4, err := os.ReadFile(filepath.Join(repoDir, "other.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOther4) != "mid\nold\n" {
		t.Fatalf("other.txt was unexpectedly modified by metadata-only mixed patch: %q", string(gotOther4))
	}

	// 17. Mixed patch: mode-only diff --git metadata section (old mode/new mode) followed by a different file's ---/+++ pair aborts fail-closed.
	modeOnlyMixedPatch := strings.Join([]string{
		"diff --git a/mode_only.txt b/mode_only.txt",
		"old mode 100644",
		"new mode 100755",
		"--- a/plain_src.txt",
		"+++ b/plain_src.txt",
		"@@ -1,9 +1,9 @@",
		" top",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, modeOnlyMixedPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for mode-only git + plain diff -u patch, got: %v", err)
	}

	// 18. Mixed patch: miscounted diff --git hunk (@@ -1,99 +1,99 @@) immediately followed by a plain ---/+++ section aborts fail-closed without touching either file.
	miscountedGitThenPlainPatch := strings.Join([]string{
		"diff --git a/mix_git.txt b/mix_git.txt",
		"--- a/mix_git.txt",
		"+++ b/mix_git.txt",
		"@@ -1,99 +1,99 @@",
		" g1",
		"-g2",
		"+G2",
		"--- a/other.txt",
		"+++ b/other.txt",
		"@@ -1,2 +1,2 @@",
		" mid",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, miscountedGitThenPlainPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for miscounted git hunk + plain diff -u patch, got: %v", err)
	}
	gotOther5, err := os.ReadFile(filepath.Join(repoDir, "other.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOther5) != "mid\nold\n" {
		t.Fatalf("other.txt was unexpectedly modified by miscounted git+plain patch: %q", string(gotOther5))
	}

	// 19. Mixed patch: whitespace-only separator (" " / "\t") between plain ---/+++ headers and @@ aborts fail-closed without mutating any file.
	whitespaceSepMixedPatch := strings.Join([]string{
		"diff --git a/mix_git.txt b/mix_git.txt",
		"--- a/mix_git.txt",
		"+++ b/mix_git.txt",
		"@@ -1,99 +1,99 @@",
		" g1",
		"-g2",
		"+G2",
		"--- a/other.txt",
		"+++ b/other.txt",
		" \t",
		"@@ -1,2 +1,2 @@",
		" mid",
		"-old",
		"+HIJACKED",
		"",
	}, "\n")
	if _, err := svc.ApplyPatch(alias, whitespaceSepMixedPatch, false); !errors.Is(err, ErrPatchParse) {
		t.Fatalf("expected ErrPatchParse for mixed git+plain patch with whitespace-only separator before @@, got: %v", err)
	}
	gotOther6, err := os.ReadFile(filepath.Join(repoDir, "other.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(gotOther6) != "mid\nold\n" {
		t.Fatalf("other.txt was unexpectedly modified by whitespace-separator mixed patch: %q", string(gotOther6))
	}
}
