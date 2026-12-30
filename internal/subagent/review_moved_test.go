package subagent

import (
	"strings"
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
	report := analyzeDiffMovedBlocks(patch)
	if len(report.ExactMoves) != 1 {
		t.Fatalf("expected 1 exact move, got %d (%+v)", len(report.ExactMoves), report.ExactMoves)
	}
	m := report.ExactMoves[0]
	if !m.SamePackage || m.FromFile != "internal/foo/old.go" || m.ToFile != "internal/foo/new.go" || m.LineCount != 7 {
		t.Fatalf("unexpected match: %+v", m)
	}
	rendered := formatMovedBlockSections(report)
	if !strings.Contains(rendered, "## Relocated / Unchanged Code Blocks") ||
		!strings.Contains(rendered, "same-package exact move") {
		t.Fatalf("unexpected rendered section:\n%s", rendered)
	}
}

func TestAnalyzeDiffMovedBlocks_CrossPackageNeverExempted(t *testing.T) {
	patch := `diff --git a/internal/a/old.go b/internal/a/old.go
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
	report := analyzeDiffMovedBlocks(patch)
	if len(report.ExactMoves) != 1 {
		t.Fatalf("expected 1 cross-package move, got %d", len(report.ExactMoves))
	}
	if report.ExactMoves[0].SamePackage {
		t.Fatalf("cross-package move must have SamePackage=false: %+v", report.ExactMoves[0])
	}
	rendered := formatMovedBlockSections(report)
	if !strings.Contains(rendered, "CROSS-PACKAGE MOVE") || !strings.Contains(rendered, "FULL REVIEW REQUIRED") {
		t.Fatalf("cross-package move must require full review:\n%s", rendered)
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
	report := analyzeDiffMovedBlocks(patch)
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

func TestAnalyzeDiffMovedBlocks_TrivialOversizedAndMalformedFailOpen(t *testing.T) {
	// Trivial < 5-line block should be ignored.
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
	if r := analyzeDiffMovedBlocks(trivial); !r.empty() {
		t.Fatalf("expected trivial block ignored, got %+v", r)
	}

	// Oversized patch fails open to empty report.
	oversized := strings.Repeat("a", maxMovedAnalysisBytes+1)
	if r := analyzeDiffMovedBlocks(oversized); !r.empty() {
		t.Fatalf("expected oversized patch to fail open, got %+v", r)
	}

	// Malformed patch fails open to empty report.
	if r := analyzeDiffMovedBlocks("not a unified diff at all"); !r.empty() {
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
