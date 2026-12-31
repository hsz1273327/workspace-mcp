package subagent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestValidateGitRefAndPaths(t *testing.T) {
	for _, bad := range []string{"-evil", "a..b", "a b", "main@{1}", "bad\nref"} {
		if err := ValidateGitRef(bad, "head_ref"); err == nil {
			t.Fatalf("expected invalid git ref error for %q", bad)
		}
	}
	for _, good := range []string{"", "master", "feature/subagent-review", "refs/heads/main", "e83ef7f"} {
		if err := ValidateGitRef(good, "head_ref"); err != nil {
			t.Fatalf("expected valid git ref for %q, got %v", good, err)
		}
	}

	if _, err := ValidateReviewPaths([]string{"../escape"}); err == nil {
		t.Fatalf("expected traversal path error")
	}
	if _, err := ValidateReviewPaths([]string{"/abs/path"}); err == nil {
		t.Fatalf("expected absolute path error")
	}
	if _, err := ValidateReviewPaths([]string{"-flag"}); err == nil {
		t.Fatalf("expected leading dash path error")
	}
	got, err := ValidateReviewPaths([]string{"internal/subagent", "cmd/workspace-mcp/main.go"})
	if err != nil || len(got) != 2 {
		t.Fatalf("unexpected ValidateReviewPaths result: %v, %v", got, err)
	}
}

func TestPrepareAndRunReviewIsolatedWorktree(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	runGitTest(t, repoRoot, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "app.go"), []byte("package demo\nfunc V() int { return 1 }\n"), 0o644); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTest(t, repoRoot, "add", "app.go")
	runGitTest(t, repoRoot, "commit", "-m", "initial")

	runGitTest(t, repoRoot, "checkout", "-b", "feature/v2")
	if err := os.WriteFile(filepath.Join(repoRoot, "app.go"), []byte("package demo\nfunc V() int { return 2 }\n"), 0o644); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	runGitTest(t, repoRoot, "add", "app.go")
	runGitTest(t, repoRoot, "commit", "-m", "bump to v2")

	// Switch back to master and leave an uncommitted file so we verify the active working tree is untouched.
	runGitTest(t, repoRoot, "checkout", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "dirty.txt"), []byte("wip"), 0o644); err != nil {
		t.Fatalf("write dirty.txt: %v", err)
	}

	mockPi := filepath.Join(wsRoot, "mock-pi.sh")
	script := `#!/bin/sh
set -eu
PROMPT=$(cat)
VLINE=$(grep 'return ' app.go)
HAS_DIFF=$(printf '%s' "$PROMPT" | grep -c '## Diff Patch (git)')
printf '{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"VERDICT=APPROVE LINE=%s HAS_DIFF=%s"}],"stopReason":"stop"}}\n' \
  "$VLINE" "$HAS_DIFF"
`
	if err := os.WriteFile(mockPi, []byte(script), 0o700); err != nil {
		t.Fatalf("write mock pi: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         mockPi,
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
		BaseRef:  "master",
		HeadRef:  "feature/v2",
		Focus:    "return value accuracy",
	})
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	if !prep.Isolated {
		t.Fatalf("expected isolated worktree for explicit head_ref")
	}
	if !strings.HasPrefix(prep.ReviewWorkDir, filepath.Join(wsRoot, ReviewWorktreeDirName)) {
		t.Fatalf("expected worktree under workspace root hidden dir, got %q", prep.ReviewWorkDir)
	}
	if !strings.Contains(prep.Prompt, "return value accuracy") || !strings.Contains(prep.Prompt, "app.go") {
		t.Fatalf("built-in prompt missing expected focus or change summary:\n%s", prep.Prompt)
	}
	if !strings.Contains(prep.ChangeSummary, "Diff stat:") || !strings.Contains(prep.ChangeSummary, "M\tapp.go") {
		t.Fatalf("expected both --name-status and --stat in ChangeSummary, got:\n%s", prep.ChangeSummary)
	}
	if !strings.Contains(prep.DiffPatch, "+func V() int { return 2 }") || !strings.Contains(prep.DiffPatch, "-func V() int { return 1 }") {
		t.Fatalf("expected unified diff hunks in DiffPatch, got:\n%s", prep.DiffPatch)
	}
	if !strings.Contains(prep.Prompt, "## Diff Patch (git)") || !strings.Contains(prep.Prompt, "+func V() int { return 2 }") {
		t.Fatalf("expected Diff Patch section in prompt, got:\n%s", prep.Prompt)
	}

	res, err := eng.RunReview(context.Background(), prep, "", "", 0)
	if err != nil {
		prep.Cleanup()
		t.Fatalf("RunReview: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.FinalText, "return 2") || !strings.Contains(res.FinalText, "HAS_DIFF=1") {
		prep.Cleanup()
		t.Fatalf("unexpected review result: %+v", res)
	}

	prep.Cleanup()
	if _, err := os.Stat(prep.ReviewWorkDir); !os.IsNotExist(err) {
		t.Fatalf("expected isolated worktree to be removed after Cleanup, stat err=%v", err)
	}
	// Developer's active branch and dirty file must remain untouched.
	if branch := runGitTest(t, repoRoot, "rev-parse", "--abbrev-ref", "HEAD"); branch != "master" {
		t.Fatalf("expected active branch master untouched, got %q", branch)
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "dirty.txt")); err != nil {
		t.Fatalf("expected uncommitted dirty.txt untouched: %v", err)
	}
}

func TestPrepareReviewFullModeAndInvalidMode(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(filepath.Join(repoRoot, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	runGitTest(t, repoRoot, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "util.go"), []byte("package pkg\n"), 0o644); err != nil {
		t.Fatalf("write util.go: %v", err)
	}
	runGitTest(t, repoRoot, "add", ".")
	runGitTest(t, repoRoot, "commit", "-m", "init")

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "pi",
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	if _, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "bogus",
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
	}); err == nil || !strings.Contains(err.Error(), "invalid review mode") {
		t.Fatalf("expected invalid review mode error, got %v", err)
	}

	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "full",
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
		BaseRef:  "master", // ignored in full mode
		Paths:    []string{"pkg"},
	})
	if err != nil {
		t.Fatalf("PrepareReview(full): %v", err)
	}
	defer prep.Cleanup()

	if prep.Mode != ReviewModeFull || prep.BaseRef != "" {
		t.Fatalf("expected mode=full and empty BaseRef, got mode=%q base=%q", prep.Mode, prep.BaseRef)
	}
	if !strings.Contains(prep.Prompt, "Repository Tracked Files Inventory") || !strings.Contains(prep.Prompt, "pkg/util.go") {
		t.Fatalf("full review prompt missing tracked file inventory:\n%s", prep.Prompt)
	}
	if strings.Contains(prep.Prompt, "main.go") {
		t.Fatalf("expected paths filter [pkg] to exclude main.go from inventory:\n%s", prep.Prompt)
	}
}

func TestCustomReviewPromptTemplates(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	runGitTest(t, repoRoot, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatalf("write a.go: %v", err)
	}
	runGitTest(t, repoRoot, "add", ".")
	runGitTest(t, repoRoot, "commit", "-m", "init")

	fullPromptFile := filepath.Join(wsRoot, "full-review.txt")
	if err := os.WriteFile(fullPromptFile, []byte("CUSTOM FULL AUDIT INSTRUCTIONS: check Go idioms strictly."), 0o600); err != nil {
		t.Fatalf("write fullPromptFile: %v", err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:              true,
		Runtime:              "direct",
		Binary:               "pi",
		DefaultTimeout:       config.Duration{Duration: 10 * time.Second},
		MaxTimeout:           config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:        true,
		ReviewPrompt:         "CUSTOM DIFF INSTRUCTIONS: focus on backward compatibility.",
		FullReviewPromptFile: fullPromptFile,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prepDiff, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "diff",
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
	})
	if err != nil {
		t.Fatalf("PrepareReview(diff): %v", err)
	}
	defer prepDiff.Cleanup()
	if !strings.Contains(prepDiff.Prompt, "CUSTOM DIFF INSTRUCTIONS: focus on backward compatibility.") {
		t.Fatalf("expected custom inline diff prompt, got:\n%s", prepDiff.Prompt)
	}

	prepFull, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "full",
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
	})
	if err != nil {
		t.Fatalf("PrepareReview(full): %v", err)
	}
	defer prepFull.Cleanup()
	if !strings.Contains(prepFull.Prompt, "CUSTOM FULL AUDIT INSTRUCTIONS: check Go idioms strictly.") {
		t.Fatalf("expected custom file-backed full prompt, got:\n%s", prepFull.Prompt)
	}
}

func TestTruncateUTF8BytesPreservesValidRunes(t *testing.T) {
	s := "你好世界🚀abc" // 3+3+3+3+4+3 = 19 bytes
	for maxBytes := 0; maxBytes <= len(s)+2; maxBytes++ {
		got := truncateUTF8Bytes(s, maxBytes)
		if !utf8.ValidString(got) {
			t.Fatalf("truncateUTF8Bytes(%q, %d) produced invalid UTF-8: %x", s, maxBytes, []byte(got))
		}
		if len(got) > maxBytes {
			t.Fatalf("truncateUTF8Bytes(%q, %d) len=%d > maxBytes", s, maxBytes, len(got))
		}
		if !strings.HasPrefix(s, got) {
			t.Fatalf("truncateUTF8Bytes(%q, %d) = %q is not a prefix", s, maxBytes, got)
		}
	}
}

func TestPrepareReviewDiffPatchTruncationAndFence(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	runGitTest(t, repoRoot, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "add", "README.md")
	runGitTest(t, repoRoot, "commit", "-m", "initial")

	// Add a large diff containing multi-byte UTF-8 and triple backticks.
	bigContent := "# Demo\n\n```go\n" + strings.Repeat("// 你好世界-line-payload\n", 20) + "```\n"
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte(bigContent), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "add", "README.md")
	runGitTest(t, repoRoot, "commit", "-m", "expand readme")

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:            true,
		Runtime:            "direct",
		Binary:             "/bin/true",
		DefaultTimeout:     config.Duration{Duration: 15 * time.Second},
		MaxTimeout:         config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:      true,
		ReviewMaxDiffBytes: 240,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// 1. Clean branch with no base_ref falls back to latest commit diff and truncates cleanly.
	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
	})
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	defer prep.Cleanup()

	if !utf8.ValidString(prep.DiffPatch) {
		t.Fatalf("truncated DiffPatch is not valid UTF-8")
	}
	if len(prep.DiffPatch) > 240 {
		t.Fatalf("expected truncated DiffPatch length <= 240, got %d", len(prep.DiffPatch))
	}
	if !strings.Contains(prep.DiffPatch, "[diff truncated at 240 bytes; inspect remaining changed files with read/grep]") {
		t.Fatalf("expected truncation marker in DiffPatch, got:\n%s", prep.DiffPatch)
	}
	if !strings.Contains(prep.Prompt, "````diff\n") {
		t.Fatalf("expected 4-backtick fence when diff contains triple backticks, got:\n%s", prep.Prompt)
	}

	// 2. Uncommitted working-tree changes are captured when base_ref is empty.
	engDefault, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "/bin/true",
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine(default): %v", err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte(bigContent+"uncommitted-marker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prepDirty, err := engDefault.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
	})
	if err != nil {
		t.Fatalf("PrepareReview(dirty): %v", err)
	}
	defer prepDirty.Cleanup()
	if !strings.Contains(prepDirty.DiffPatch, "+uncommitted-marker") {
		t.Fatalf("expected uncommitted diff hunk in DiffPatch, got:\n%s", prepDirty.DiffPatch)
	}

	// 3. Full mode must never inject Diff Patch even if DiffPatch is supplied to BuildReviewPrompt.
	fullPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:          ReviewModeFull,
		ChangeSummary: "README.md",
		DiffPatch:     "+should-not-appear",
	})
	if strings.Contains(fullPrompt, "## Diff Patch (git)") || strings.Contains(fullPrompt, "+should-not-appear") {
		t.Fatalf("expected full mode prompt to omit Diff Patch section, got:\n%s", fullPrompt)
	}
}

func TestPrepareReviewDiffPatchInvalidUTF8PathsAndBestEffortFailure(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(filepath.Join(repoRoot, "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}

	runGitTest(t, repoRoot, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "a.txt"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "b.txt"), []byte("world\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "add", ".")
	runGitTest(t, repoRoot, "commit", "-m", "initial")

	runGitTest(t, repoRoot, "checkout", "-b", "feat/paths")
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "a.txt"), []byte{'b', 'a', 'd', 0xff, 0xfe, '\n'}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "b.txt"), []byte("world v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "add", ".")
	runGitTest(t, repoRoot, "commit", "-m", "commit feat/paths")
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "a.txt"), []byte{'b', 'a', 'd', 0xff, 0xfe, '\n', 'w', 'i', 'p', '\n'}, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoRoot, "pkg", "b.txt"), []byte("world v2 uncommitted\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "/bin/true",
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  "github.com/acme/demo",
		RepoRoot: repoRoot,
		BaseRef:  "master",
		Paths:    []string{"pkg/a.txt"},
	})
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	defer prep.Cleanup()

	if !utf8.ValidString(prep.DiffPatch) {
		t.Fatalf("expected invalid UTF-8 diff bytes to be sanitized")
	}
	if !strings.Contains(prep.DiffPatch, "# Uncommitted working-tree diff") || !strings.Contains(prep.DiffPatch, "+wip") {
		t.Fatalf("expected uncommitted working-tree diff for pkg/a.txt, got:\n%s", prep.DiffPatch)
	}
	if strings.Contains(prep.DiffPatch, "pkg/b.txt") {
		t.Fatalf("expected paths filter to exclude pkg/b.txt, got:\n%s", prep.DiffPatch)
	}

	promptWithBacktickSummary := BuildReviewPrompt(ReviewPromptInput{
		Mode:          ReviewModeDiff,
		ChangeSummary: "M\tfile```name.go",
	})
	if !strings.Contains(promptWithBacktickSummary, "````\nM\tfile```name.go\n````") {
		t.Fatalf("expected dynamic 4-backtick fence for summary, got:\n%s", promptWithBacktickSummary)
	}

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	fallback := eng.collectDiffPatchBestEffort(canceledCtx, repoRoot, nil, "master", "HEAD", false, nil, 4096)
	if !strings.Contains(fallback, "(diff patch unavailable:") {
		t.Fatalf("expected non-fatal fallback marker on diff error, got: %q", fallback)
	}
}

func TestPrepareReviewRegistersWorktreeBeforeCreation(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "acme", "wt-order")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "init", "-b", "master")
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "add", ".")
	runGitTest(t, repoRoot, "commit", "-m", "init")
	runGitTest(t, repoRoot, "checkout", "-b", "feat/wt")
	if err := os.WriteFile(filepath.Join(repoRoot, "README.md"), []byte("hi v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoRoot, "add", ".")
	runGitTest(t, repoRoot, "commit", "-m", "v2")

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "/bin/true",
		DefaultTimeout: config.Duration{Duration: 15 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	var registeredDir string
	var existedAtRegister bool
	unregistered := false
	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  "github.com/acme/wt-order",
		RepoRoot: repoRoot,
		BaseRef:  "master",
		HeadRef:  "feat/wt",
		RegisterWorktree: func(dir string) func() {
			registeredDir = dir
			_, statErr := os.Stat(dir)
			existedAtRegister = statErr == nil
			return func() { unregistered = true }
		},
	})
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	if registeredDir == "" || registeredDir != prep.ReviewWorkDir {
		t.Fatalf("expected RegisterWorktree(%q), got %q", prep.ReviewWorkDir, registeredDir)
	}
	if existedAtRegister {
		t.Fatalf("expected RegisterWorktree to be called BEFORE git worktree add created %q", registeredDir)
	}
	prep.Cleanup()
	if !unregistered {
		t.Fatalf("expected unregister callback to run during Cleanup")
	}
}

func TestPrepareReview_DerivedWorkDirMatchesAuthorizeTaskSubmit(t *testing.T) {
	wsRoot := t.TempDir()
	project := "github.com/org/sample"
	repoDir := filepath.Join(wsRoot, "github.com", "org", "sample")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoDir, "init")
	runGitTest(t, repoDir, "config", "user.email", "test@example.com")
	runGitTest(t, repoDir, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, repoDir, "add", ".")
	runGitTest(t, repoDir, "commit", "-m", "init")
	headSHA := strings.TrimSpace(runGitTest(t, repoDir, "rev-parse", "HEAD"))

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:       true,
		ReviewEnabled: true,
		Runtime:       "direct",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  project,
		RepoRoot: repoDir,
		Mode:     string(ReviewModeFull),
		HeadRef:  headSHA,
	})
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	defer prep.Cleanup()
	if prep.HeadSHA != headSHA {
		t.Fatalf("expected prep.HeadSHA=%q, got %q", headSHA, prep.HeadSHA)
	}
	prepWorking, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  project,
		RepoRoot: repoDir,
		Mode:     string(ReviewModeFull),
	})
	if err != nil {
		t.Fatalf("PrepareReview working tree: %v", err)
	}
	if prepWorking.ResolvedHead != "HEAD" || prepWorking.HeadSHA != headSHA {
		t.Fatalf("expected working-tree ResolvedHead=HEAD HeadSHA=%q, got ResolvedHead=%q HeadSHA=%q", headSHA, prepWorking.ResolvedHead, prepWorking.HeadSHA)
	}

	cfg := config.Default()
	cfg.Workspace.Root = wsRoot
	cfg.Auth.LocalDevBypass = true
	cfg.Sideload.Subagent.Enabled = true
	cfg.Sideload.Subagent.ReviewEnabled = true
	cfg.Sideload.Subagent.Runtime = "direct"
	plan, err := config.Resolve(cfg)
	if err != nil {
		t.Fatalf("config.Resolve: %v", err)
	}
	authz, err := security.NewAuthorizerFromPlan(plan)
	if err != nil {
		t.Fatalf("NewAuthorizerFromPlan: %v", err)
	}

	v, err := authz.AuthorizeTaskSubmit(context.Background(), security.TaskScope{
		Kind:           security.TaskScopeProject,
		Project:        project,
		DerivedWorkDir: prep.ReviewWorkDir,
	}, security.ToolReviewCode)
	if err != nil || !v.IsValid() {
		t.Fatalf("expected PrepareReview worktree %q to pass AuthorizeTaskSubmit, got err=%v", prep.ReviewWorkDir, err)
	}
	// Same worktree must be rejected if submitted under a different project.
	if _, err := authz.AuthorizeTaskSubmit(context.Background(), security.TaskScope{
		Kind:           security.TaskScopeProject,
		Project:        "github.com/org/other",
		DerivedWorkDir: prep.ReviewWorkDir,
	}, security.ToolReviewCode); err == nil {
		t.Fatal("expected PrepareReview worktree to be rejected for a different project")
	}
}

func TestPrepareReviewHeadSHALocalOnlyNoOriginFallback(t *testing.T) {
	wsRoot := t.TempDir()
	remoteDir := filepath.Join(wsRoot, "remote")
	localDir := filepath.Join(wsRoot, "local")
	if err := os.MkdirAll(remoteDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(localDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, remoteDir, "init", "-b", "master")
	runGitTest(t, remoteDir, "config", "user.email", "test@example.com")
	runGitTest(t, remoteDir, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(remoteDir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, remoteDir, "add", ".")
	runGitTest(t, remoteDir, "commit", "-m", "remote init")

	runGitTest(t, localDir, "init", "-b", "master")
	runGitTest(t, localDir, "remote", "add", "origin", remoteDir)
	runGitTest(t, localDir, "fetch", "origin", "master")
	runGitTest(t, localDir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/master")
	// Swap origin URL to HTTPS so refs/remotes/origin/HEAD stays intact while passing git config validation.
	runGitTest(t, localDir, "remote", "set-url", "origin", "https://example.com/acme/unborn.git")

	eng, err := NewEngine(config.SubagentConfig{Enabled: true, ReviewEnabled: true, Runtime: "direct"}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Project:  "github.com/acme/unborn",
		RepoRoot: localDir,
		Mode:     string(ReviewModeFull),
	})
	if err != nil {
		t.Fatalf("PrepareReview unborn HEAD: %v", err)
	}
	defer prep.Cleanup()
	if prep.HeadSHA != "" {
		t.Fatalf("expected empty HeadSHA for unborn local HEAD (no origin/HEAD fallback), got %q", prep.HeadSHA)
	}
}
