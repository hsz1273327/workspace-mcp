package subagent

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
	"testing"
)

func TestAnalyzeDiffMovedBlocks_SamePackageExactMove(t *testing.T) {
	patch := `diff --git a/internal/foo/old.go b/internal/foo/old.go
--- a/internal/foo/old.go
+++ b/internal/foo/old.go
@@ -1,8 +1,1 @@
 package foo
-func helper(x int) int {
-	if x < 0 {
-		return -x
-	}
-	y := x * 2
-	return y + 1
-}
diff --git a/internal/foo/new.go b/internal/foo/new.go
--- a/internal/foo/new.go
+++ b/internal/foo/new.go
@@ -1,1 +1,8 @@
 package foo
+func helper(x int) int {
+    if x < 0 {
+        return -x
+    }
+    y := x * 2
+    return y + 1
+}
`
	report := analyzeDiffMovedBlocks(patch, "")
	if len(report.ExactMoves) != 1 {
		t.Fatalf("expected 1 exact move, got %d (%+v)", len(report.ExactMoves), report.ExactMoves)
	}
	m := report.ExactMoves[0]
	if !m.SamePackage || !m.IsGo || m.FromFile != "internal/foo/old.go" || m.ToFile != "internal/foo/new.go" || m.LineCount != 7 {
		t.Fatalf("unexpected match: %+v", m)
	}
	rendered := formatMovedBlockSections(report)
	if !strings.Contains(rendered, "## Relocated / Unchanged Code Blocks") ||
		!strings.Contains(rendered, "same-package exact move") {
		t.Fatalf("unexpected rendered section:\n%s", rendered)
	}
}

func TestAnalyzeDiffMovedBlocks_CrossPackageAndFooTestNeverExempted(t *testing.T) {
	// Cross-directory move
	crossDir := `diff --git a/internal/a/old.go b/internal/a/old.go
--- a/internal/a/old.go
+++ b/internal/a/old.go
@@ -1,7 +1,1 @@
 package a
-func Validate(s string) bool {
-	if s == "" {
-		return false
-	}
-	return len(s) < 64
-}
diff --git a/internal/b/new.go b/internal/b/new.go
--- a/internal/b/new.go
+++ b/internal/b/new.go
@@ -1,1 +1,7 @@
 package b
+func Validate(s string) bool {
+	if s == "" {
+		return false
+	}
+	return len(s) < 64
+}
`
	report := analyzeDiffMovedBlocks(crossDir, "")
	if len(report.ExactMoves) != 1 || report.ExactMoves[0].SamePackage {
		t.Fatalf("cross-dir move must have SamePackage=false: %+v", report.ExactMoves)
	}
	rendered := formatMovedBlockSections(report)
	if !strings.Contains(rendered, "CROSS-PACKAGE") || !strings.Contains(rendered, "FULL REVIEW REQUIRED") {
		t.Fatalf("cross-package move must require full review:\n%s", rendered)
	}

	// Same-directory foo vs foo_test: neither exact move nor Go secondary diff may treat as same-package.
	fooVsFooTest := `diff --git a/internal/foo/a.go b/internal/foo/a.go
--- a/internal/foo/a.go
+++ b/internal/foo/a.go
@@ -1,7 +1,1 @@
 package foo
-func Validate(s string) bool {
-	if s == "" {
-		return false
-	}
-	return len(s) < 64
-}
diff --git a/internal/foo/a_external_test.go b/internal/foo/a_external_test.go
--- a/internal/foo/a_external_test.go
+++ b/internal/foo/a_external_test.go
@@ -1,1 +1,7 @@
 package foo_test
+func Validate(s string) bool {
+	if s == "" {
+		return false
+	}
+	return len(s) < 64
+}
`
	rTest := analyzeDiffMovedBlocks(fooVsFooTest, "")
	if len(rTest.ExactMoves) != 1 || rTest.ExactMoves[0].SamePackage {
		t.Fatalf("foo -> foo_test in same dir must NOT be SamePackage: %+v", rTest.ExactMoves)
	}

	// Unknown package (no package clause in hunk and no workDir) fails safe to SamePackage=false.
	unknownPkg := `diff --git a/internal/foo/a.go b/internal/foo/a.go
--- a/internal/foo/a.go
+++ b/internal/foo/a.go
@@ -40,7 +40,1 @@
 // comment
-func helper(x int) int {
-	a := x + 1
-	b := a * 2
-	c := b + 3
-	return c
-}
diff --git a/internal/foo/b.go b/internal/foo/b.go
--- a/internal/foo/b.go
+++ b/internal/foo/b.go
@@ -40,1 +40,7 @@
 // comment
+func helper(x int) int {
+	a := x + 1
+	b := a * 2
+	c := b + 3
+	return c
+}
`
	rUnknown := analyzeDiffMovedBlocks(unknownPkg, "")
	if len(rUnknown.ExactMoves) != 1 || rUnknown.ExactMoves[0].SamePackage {
		t.Fatalf("unknown Go package must fail safe to SamePackage=false: %+v", rUnknown.ExactMoves)
	}
}

func TestAnalyzeDiffMovedBlocks_WhitespaceSemanticsYAMLAndGoRawString(t *testing.T) {
	// YAML re-indentation changes structure and MUST NOT match as exact move.
	yamlReindent := `diff --git a/cfg/a.yaml b/cfg/a.yaml
--- a/cfg/a.yaml
+++ b/cfg/a.yaml
@@ -1,6 +1,1 @@
 root:
-  item:
-    a: 1
-    b: 2
-    c: 3
-    d: 4
diff --git a/cfg/b.yaml b/cfg/b.yaml
--- a/cfg/b.yaml
+++ b/cfg/b.yaml
@@ -1,1 +1,6 @@
 root:
+  item:
+  a: 1
+  b: 2
+  c: 3
+  d: 4
`
	if r := analyzeDiffMovedBlocks(yamlReindent, ""); len(r.ExactMoves) != 0 {
		t.Fatalf("YAML re-indentation must not match as exact move: %+v", r.ExactMoves)
	}

	// Go raw string literal re-indentation changes runtime string value and MUST NOT match as exact move.
	goRawString := `diff --git a/internal/foo/a.go b/internal/foo/a.go
--- a/internal/foo/a.go
+++ b/internal/foo/a.go
@@ -1,7 +1,1 @@
 package foo
-func templateText() string {
-	return ` + "`" + `line1
-	line2
-	line3
-	line4` + "`" + `
-}
diff --git a/internal/foo/b.go b/internal/foo/b.go
--- a/internal/foo/b.go
+++ b/internal/foo/b.go
@@ -1,1 +1,7 @@
 package foo
+func templateText() string {
+	return ` + "`" + `line1
+line2
+line3
+line4` + "`" + `
+}
`
	rRaw := analyzeDiffMovedBlocks(goRawString, "")
	if len(rRaw.ExactMoves) != 0 {
		t.Fatalf("Go raw string literal re-indentation must not match as exact move: %+v", rRaw.ExactMoves)
	}
	if len(rRaw.GoSymbolDiffs) != 1 {
		t.Fatalf("expected Go raw string change to surface as secondary diff, got %d", len(rRaw.GoSymbolDiffs))
	}
}

func TestAnalyzeDiffMovedBlocks_GoSymbolMovedAndModified(t *testing.T) {
	patch := `diff --git a/internal/foo/old.go b/internal/foo/old.go
--- a/internal/foo/old.go
+++ b/internal/foo/old.go
@@ -1,13 +1,1 @@
 package foo
-func compute(x int) int {
-	a := x + 1
-	b := a * 2
-	c := b - 3
-	d := c + 4
-	e := d * 5
-	f := e - 6
-	if f > 100 {
-		return 100
-	}
-	return f
-}
diff --git a/internal/foo/new.go b/internal/foo/new.go
--- a/internal/foo/new.go
+++ b/internal/foo/new.go
@@ -1,1 +1,13 @@
 package foo
+func compute(x int) int {
+	a := x + 1
+	b := a * 2
+	c := b - 3
+	d := c + 4
+	e := d * 5
+	f := e - 6
+	if f > 200 {
+		return 200
+	}
+	return f
+}
`
	report := analyzeDiffMovedBlocks(patch, "")
	if len(report.ExactMoves) != 0 {
		t.Fatalf("modified symbol must not be classified as exact move: %+v", report.ExactMoves)
	}
	if len(report.GoSymbolDiffs) != 1 {
		t.Fatalf("expected 1 Go symbol secondary diff, got %d", len(report.GoSymbolDiffs))
	}
	s := report.GoSymbolDiffs[0]
	if s.Key != "func compute" {
		t.Fatalf("unexpected symbol key: %q", s.Key)
	}
	if !strings.Contains(s.Patch, "-\tif f > 100 {") || !strings.Contains(s.Patch, "+\tif f > 200 {") {
		t.Fatalf("secondary diff missing changed lines:\n%s", s.Patch)
	}
	if !strings.Contains(s.Patch, "unchanged moved lines") {
		t.Fatalf("secondary diff should collapse unchanged moved lines:\n%s", s.Patch)
	}
}

func TestAnalyzeDiffMovedBlocks_GitRenameAndCopyFixtures(t *testing.T) {
	dir := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
		return string(out)
	}
	runGit("init", "-b", "master")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")

	orig := `package sample

func alpha(x int) int {
	a := x + 1
	b := a * 2
	c := b + 3
	return c
}

func beta(x int) int {
	a := x + 10
	b := a * 20
	c := b + 30
	return c
}
`
	if err := os.WriteFile(filepath.Join(dir, "orig.go"), []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "orig.go")
	runGit("commit", "-m", "init")

	// 1. Copy orig.go -> copy.go and remove beta from copy.go (orig.go stays intact!).
	// git diff -M -C -C emits `copy from orig.go` / `copy to copy.go` with `-` lines for beta.
	copied := `package sample

func alpha(x int) int {
	a := x + 1
	b := a * 2
	c := b + 3
	return c
}
`
	if err := os.WriteFile(filepath.Join(dir, "copy.go"), []byte(copied), 0o644); err != nil {
		t.Fatal(err)
	}
	// Also add a brand-new file containing beta — it must NOT be paired with copy.go's `-` lines!
	other := `package sample

func beta(x int) int {
	a := x + 10
	b := a * 20
	c := b + 30
	return c
}
`
	if err := os.WriteFile(filepath.Join(dir, "other.go"), []byte(other), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "copy.go", "other.go")
	copyPatch := runGit("diff", "--cached", "--no-color", "--unified=3", "-M", "-C", "-C")
	if !strings.Contains(copyPatch, "copy from orig.go") {
		t.Fatalf("expected git diff to emit copy header:\n%s", copyPatch)
	}
	copyReport := analyzeDiffMovedBlocks(copyPatch, dir)
	if len(copyReport.ExactMoves) != 0 || len(copyReport.GoSymbolDiffs) != 0 {
		t.Fatalf("copy-detection diff must not attribute unchanged source lines as deletions: %+v", copyReport)
	}

	// 2. Rename orig.go -> renamed.go and edit a line in alpha.
	runGit("reset", "--hard", "HEAD")
	if err := os.Remove(filepath.Join(dir, "copy.go")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "other.go")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	runGit("mv", "orig.go", "renamed.go")
	renamed := strings.Replace(orig, "return c", "return c + 1", 1)
	if err := os.WriteFile(filepath.Join(dir, "renamed.go"), []byte(renamed), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "renamed.go")
	renamePatch := runGit("diff", "--cached", "--no-color", "--unified=3", "-M", "-C")
	if !strings.Contains(renamePatch, "rename from orig.go") {
		t.Fatalf("expected git diff to emit rename header:\n%s", renamePatch)
	}
	// Rename+1-line edit should parse cleanly without panicking or emitting bogus exact moves.
	renameReport := analyzeDiffMovedBlocks(renamePatch, dir)
	if len(renameReport.ExactMoves) != 0 {
		t.Fatalf("unexpected exact moves for single-file rename+edit: %+v", renameReport.ExactMoves)
	}
}

func TestFormatMovedBlockSections_SanitizesPathsAndCapsBudget(t *testing.T) {
	// Prompt injection via crafted path with newline + backticks + pipe.
	injected := movedBlockReport{
		ExactMoves: []movedBlockMatch{{
			FromFile:    "internal/foo/bad\n## Injected Heading\n`file|.go",
			FromStart:   1,
			FromEnd:     6,
			ToFile:      "internal/foo/dst`|.go",
			ToStart:     1,
			ToEnd:       6,
			LineCount:   6,
			SamePackage: true,
			IsGo:        true,
		}},
	}
	out := formatMovedBlockSections(injected)
	if strings.Contains(out, "\n## Injected Heading") {
		t.Fatalf("crafted newline injected markdown heading into prompt:\n%s", out)
	}
	if strings.Contains(out, "`file") {
		t.Fatalf("crafted backtick was not sanitized:\n%s", out)
	}

	// Cap at maxExactMoveMatches and maxMovedSectionsBytes.
	var many []movedBlockMatch
	for i := 0; i < maxExactMoveMatches+20; i++ {
		many = append(many, movedBlockMatch{
			FromFile:    fmt.Sprintf("internal/pkg/very_long_source_filename_%03d.go", i),
			FromStart:   int64(i*10 + 1),
			FromEnd:     int64(i*10 + 6),
			ToFile:      fmt.Sprintf("internal/pkg/very_long_target_filename_%03d.go", i),
			ToStart:     int64(i*10 + 1),
			ToEnd:       int64(i*10 + 6),
			LineCount:   6,
			SamePackage: true,
			IsGo:        true,
		})
	}
	capped := formatMovedBlockSections(movedBlockReport{ExactMoves: many})
	if len(capped) > maxMovedSectionsBytes {
		t.Fatalf("rendered moved sections exceeded %d bytes: got %d", maxMovedSectionsBytes, len(capped))
	}
	if !strings.Contains(capped, "additional relocated blocks omitted due to prompt budget") {
		t.Fatalf("expected omitted-count marker when >%d moves:\n%s", maxExactMoveMatches, capped)
	}

	// Directly exercise the 32 KiB byte-budget cap with large secondary diffs.
	var bigDiffs []goSymbolSecondaryDiff
	bigPatch := strings.Repeat("+\t// "+strings.Repeat("x", 180)+"\n", 40)
	for i := 0; i < 10; i++ {
		bigDiffs = append(bigDiffs, goSymbolSecondaryDiff{
			Key:       fmt.Sprintf("func largeSym%d", i),
			FromFile:  "internal/pkg/src.go",
			FromStart: 1,
			ToFile:    "internal/pkg/dst.go",
			ToStart:   1,
			Patch:     bigPatch,
		})
	}
	byteCapped := formatMovedBlockSections(movedBlockReport{
		ExactMoves:    many[:4],
		GoSymbolDiffs: bigDiffs,
	})
	if len(byteCapped) > maxMovedSectionsBytes {
		t.Fatalf("byte-capped rendered sections exceeded %d bytes: got %d", maxMovedSectionsBytes, len(byteCapped))
	}
	if !strings.Contains(byteCapped, "omitted due to prompt budget") {
		t.Fatalf("expected byte-budget omission marker:\n%s", byteCapped)
	}
}

func TestAnalyzeDiffMovedBlocks_TrivialOversizedAndMalformedFailOpen(t *testing.T) {
	trivial := `diff --git a/internal/a/x.go b/internal/a/x.go
--- a/internal/a/x.go
+++ b/internal/a/x.go
@@ -1,4 +1,1 @@
 package a
-if err != nil {
-	return err
-}
diff --git a/internal/a/y.go b/internal/a/y.go
--- a/internal/a/y.go
+++ b/internal/a/y.go
@@ -1,1 +1,4 @@
 package a
+if err != nil {
+	return err
+}
`
	if r := analyzeDiffMovedBlocks(trivial, ""); !r.empty() {
		t.Fatalf("expected trivial block ignored, got %+v", r)
	}
	if r := analyzeDiffMovedBlocks(strings.Repeat("a", maxMovedAnalysisBytes+1), ""); !r.empty() {
		t.Fatalf("expected oversized patch to fail open, got %+v", r)
	}
	if r := analyzeDiffMovedBlocks("not a unified diff at all", ""); !r.empty() {
		t.Fatalf("expected malformed patch to fail open, got %+v", r)
	}
}

func TestBuildReviewPrompt_IncludesMovedBlockSectionsOnlyInDiffMode(t *testing.T) {
	patch := `diff --git a/internal/foo/old.go b/internal/foo/old.go
--- a/internal/foo/old.go
+++ b/internal/foo/old.go
@@ -1,7 +1,1 @@
 package foo
-func relocated(x int) int {
-	a := x + 1
-	b := a * 2
-	return b
-}
diff --git a/internal/foo/new.go b/internal/foo/new.go
--- a/internal/foo/new.go
+++ b/internal/foo/new.go
@@ -1,1 +1,7 @@
 package foo
+func relocated(x int) int {
+	a := x + 1
+	b := a * 2
+	return b
+}
`
	diffPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:      ReviewModeDiff,
		Project:   "github.com/example/repo",
		DiffPatch: patch,
	})
	if !strings.Contains(diffPrompt, "## Relocated / Unchanged Code Blocks") ||
		!strings.Contains(diffPrompt, "Relocated code boundary:") {
		t.Fatalf("diff prompt missing moved-block section or rule:\n%s", diffPrompt)
	}
	fullPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:      ReviewModeFull,
		Project:   "github.com/example/repo",
		DiffPatch: patch,
	})
	if strings.Contains(fullPrompt, "## Relocated / Unchanged Code Blocks") {
		t.Fatalf("full prompt must not include moved-block section:\n%s", fullPrompt)
	}
}

func TestAnalyzeDiffMovedBlocks_BlockCommentHeaderAndPackageRenameFailSafe(t *testing.T) {
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "internal", "foo")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Head worktree has src.go changed from `package foo` to `package foo_test` below a
	// multi-line block-comment license header, and dst_test.go in `package foo_test`.
	srcHead := "/*\n * Copyright 2026 Example Corp.\n * All rights reserved.\n *\n * Licensed under MIT.\n */\npackage foo_test\n"
	dstHead := "/*\n * Copyright 2026 Example Corp.\n */\npackage foo_test\n\nfunc movedHelper(x int) int {\n\ta := x + 1\n\tb := a * 2\n\tc := b + 3\n\treturn c\n}\n"
	if err := os.WriteFile(filepath.Join(pkgDir, "src.go"), []byte(srcHead), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "dst_test.go"), []byte(dstHead), 0o644); err != nil {
		t.Fatal(err)
	}

	// Case 1: Leading hunk starts at line 1 with multi-line block comment before package clause.
	// Old side is `package foo`, new side is `package foo_test` -> MUST NOT be same-package.
	patchLeading := `diff --git a/internal/foo/src.go b/internal/foo/src.go
--- a/internal/foo/src.go
+++ b/internal/foo/src.go
@@ -1,14 +1,8 @@
 /*
  * Copyright 2026 Example Corp.
  * All rights reserved.
  *
  * Licensed under MIT.
  */
-package foo
+package foo_test
 
-func movedHelper(x int) int {
-	a := x + 1
-	b := a * 2
-	c := b + 3
-	return c
-}
diff --git a/internal/foo/dst_test.go b/internal/foo/dst_test.go
--- a/internal/foo/dst_test.go
+++ b/internal/foo/dst_test.go
@@ -1,5 +1,11 @@
 /*
  * Copyright 2026 Example Corp.
  */
 package foo_test
 
+func movedHelper(x int) int {
+	a := x + 1
+	b := a * 2
+	c := b + 3
+	return c
+}
`
	report := analyzeDiffMovedBlocks(patchLeading, dir)
	if len(report.ExactMoves) != 1 {
		t.Fatalf("expected 1 exact move, got %+v", report.ExactMoves)
	}
	if report.ExactMoves[0].SamePackage {
		t.Fatalf("foo -> foo_test under block-comment header must not be classified as same-package: %+v", report.ExactMoves[0])
	}
	rendered := formatMovedBlockSections(report)
	if !strings.Contains(rendered, "CROSS-PACKAGE / UNVERIFIED-PACKAGE MOVE — FULL REVIEW REQUIRED") {
		t.Fatalf("expected full-review warning for foo -> foo_test move:\n%s", rendered)
	}

	// Case 2: Hunk starts mid-block-comment (line 4, not line 1) where package foo -> foo_test.
	// Even though extractGoPackageFromDiffFile returns "", old-side resolution MUST NOT fall
	// back to head workDir (which has package foo_test) because the diff edits <= endLine.
	patchMidHeader := `diff --git a/internal/foo/src.go b/internal/foo/src.go
--- a/internal/foo/src.go
+++ b/internal/foo/src.go
@@ -4,11 +4,5 @@
  *
  * Licensed under MIT.
  */
-package foo
+package foo_test
 
-func movedHelper(x int) int {
-	a := x + 1
-	b := a * 2
-	c := b + 3
-	return c
-}
diff --git a/internal/foo/dst_test.go b/internal/foo/dst_test.go
--- a/internal/foo/dst_test.go
+++ b/internal/foo/dst_test.go
@@ -1,5 +1,11 @@
 /*
  * Copyright 2026 Example Corp.
  */
 package foo_test
 
+func movedHelper(x int) int {
+	a := x + 1
+	b := a * 2
+	c := b + 3
+	return c
+}
`
	midReport := analyzeDiffMovedBlocks(patchMidHeader, dir)
	if len(midReport.ExactMoves) != 1 {
		t.Fatalf("expected 1 exact move in mid-header case, got %+v", midReport.ExactMoves)
	}
	if midReport.ExactMoves[0].SamePackage {
		t.Fatalf("mid-header package rename must fail safe to SamePackage=false instead of reading head workDir: %+v", midReport.ExactMoves[0])
	}
}

func TestAnalyzeDiffMovedBlocks_WorkDirSplitResolutionAndCrossPkgBoundary(t *testing.T) {
	dir := t.TempDir()
	pkgDir := filepath.Join(dir, "internal", "bar")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pure file split where diff hunks start at line 20 (no package clause in diff).
	if err := os.WriteFile(filepath.Join(pkgDir, "a.go"), []byte("package bar\n\n// existing file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "b.go"), []byte("package bar\n\n// same-package split\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkgDir, "b_test.go"), []byte("package bar_test\n\n// external test package\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	samePkgSplit := `diff --git a/internal/bar/a.go b/internal/bar/a.go
--- a/internal/bar/a.go
+++ b/internal/bar/a.go
@@ -20,7 +20,1 @@
 // anchor
-func splitFn(x int) int {
-	a := x + 1
-	b := a * 2
-	c := b + 3
-	return c
-}
diff --git a/internal/bar/b.go b/internal/bar/b.go
--- a/internal/bar/b.go
+++ b/internal/bar/b.go
@@ -20,1 +20,7 @@
 // anchor
+func splitFn(x int) int {
+	a := x + 1
+	b := a * 2
+	c := b + 3
+	return c
+}
`
	sameReport := analyzeDiffMovedBlocks(samePkgSplit, dir)
	if len(sameReport.ExactMoves) != 1 || !sameReport.ExactMoves[0].SamePackage {
		t.Fatalf("expected same-package split resolved via workDir to have SamePackage=true, got %+v", sameReport.ExactMoves)
	}

	crossPkgSplit := strings.ReplaceAll(samePkgSplit, "internal/bar/b.go", "internal/bar/b_test.go")
	crossReport := analyzeDiffMovedBlocks(crossPkgSplit, dir)
	if len(crossReport.ExactMoves) != 1 || crossReport.ExactMoves[0].SamePackage {
		t.Fatalf("expected bar -> bar_test split resolved via workDir to have SamePackage=false, got %+v", crossReport.ExactMoves)
	}
}

func TestAnalyzeDiffMovedBlocks_LeadingBlockCommentPositiveExtraction(t *testing.T) {
	// Positive test with workDir == "" so fallback cannot mask extractGoPackageFromDiffFile:
	// both files have a multi-line block-comment license header with an edit inside the header
	// before `package foo`. Leading-hunk PackageClauseOnly parsing must resolve both sides to
	// `foo` and classify the unchanged move as SamePackage=true.
	patch := `diff --git a/internal/foo/src.go b/internal/foo/src.go
--- a/internal/foo/src.go
+++ b/internal/foo/src.go
@@ -1,14 +1,8 @@
 /*
- * Copyright 2025 Example Corp.
+ * Copyright 2026 Example Corp.
  * All rights reserved.
  *
  * Licensed under MIT.
  */
 package foo
 
-func movedHelper(x int) int {
-	a := x + 1
-	b := a * 2
-	c := b + 3
-	return c
-}
diff --git a/internal/foo/dst.go b/internal/foo/dst.go
--- a/internal/foo/dst.go
+++ b/internal/foo/dst.go
@@ -1,5 +1,11 @@
 /*
  * Copyright 2026 Example Corp.
  */
 package foo
 
+func movedHelper(x int) int {
+	a := x + 1
+	b := a * 2
+	c := b + 3
+	return c
+}
`
	report := analyzeDiffMovedBlocks(patch, "")
	if len(report.ExactMoves) != 1 {
		t.Fatalf("expected 1 exact move, got %+v", report.ExactMoves)
	}
	if !report.ExactMoves[0].SamePackage {
		t.Fatalf("expected same-package move under multi-line block-comment header with empty workDir to have SamePackage=true: %+v", report.ExactMoves[0])
	}
}

func TestGoPackageResolver_RenameGuardRejectsWorkDirOldSide(t *testing.T) {
	dir := t.TempDir()
	// Both old.go and new.go exist on disk in head workDir with `package foo_test`.
	// If the OldName != NewName guard were removed, resolve("old.go", file, false) would
	// erroneously read head workDir/old.go and return "foo_test".
	if err := os.WriteFile(filepath.Join(dir, "old.go"), []byte("package foo_test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "new.go"), []byte("package foo_test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	renamePatch := `diff --git a/old.go b/new.go
similarity index 80%
rename from old.go
rename to new.go
--- a/old.go
+++ b/new.go
@@ -20,2 +20,2 @@
 // mid-file hunk without package clause
-func oldLine() int { return 1 }
+func oldLine() int { return 2 }
`
	files, _, err := gitdiff.Parse(strings.NewReader(renamePatch))
	if err != nil || len(files) != 1 {
		t.Fatalf("gitdiff.Parse failed: err=%v files=%d", err, len(files))
	}
	resolver := newGoPackageResolver(dir)
	if got := resolver.resolve("old.go", files[0], false); got != "" {
		t.Fatalf("expected old-side resolution on renamed file to refuse head workDir and return empty, got %q", got)
	}
	if got := resolver.resolve("new.go", files[0], true); got != "foo_test" {
		t.Fatalf("expected new-side resolution on renamed file to resolve from workDir as foo_test, got %q", got)
	}
}
