package subagent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestPlanReviewShards(t *testing.T) {
	t.Run("groups_by_two_segments_and_sorts_deterministically", func(t *testing.T) {
		shards := PlanReviewShards([]string{
			"internal/subagent/driver.go",
			"internal/subagent/engine.go",
			"internal/task/manager.go",
			"cmd/server/main.go",
			"go.mod",
			"./internal/subagent/driver.go", // duplicate
		})
		if len(shards) != 4 {
			t.Fatalf("expected 4 shards, got %d: %+v", len(shards), shards)
		}
		wantModules := []string{".", "cmd/server", "internal/subagent", "internal/task"}
		for i, want := range wantModules {
			if shards[i].Module != want {
				t.Fatalf("shard %d module: got %q, want %q", i, shards[i].Module, want)
			}
			if shards[i].Index != i+1 || shards[i].Total != 4 {
				t.Fatalf("shard %d index/total mismatch: %+v", i, shards[i])
			}
		}
		if len(shards[2].Files) != 2 {
			t.Fatalf("expected deduplicated 2 files in internal/subagent, got %v", shards[2].Files)
		}
	})

	t.Run("auto_deepens_single_subtree", func(t *testing.T) {
		shards := PlanReviewShards([]string{
			"scripts/ui/screens/battle.gd",
			"scripts/ui/widgets/card.gd",
			"scripts/ui/widgets/map.gd",
		})
		if len(shards) != 2 {
			t.Fatalf("expected 2 deepened shards, got %d: %+v", len(shards), shards)
		}
		if shards[0].Module != "scripts/ui/screens" || shards[1].Module != "scripts/ui/widgets" {
			t.Fatalf("unexpected deepened modules: %+v", shards)
		}
	})

	t.Run("empty_input_returns_nil", func(t *testing.T) {
		if got := PlanReviewShards(nil); got != nil {
			t.Fatalf("expected nil, got %+v", got)
		}
	})

	t.Run("preserves_spaces_and_backslashes_in_posix_paths", func(t *testing.T) {
		shards := PlanReviewShards([]string{
			"pkg/odd/ lead.go",
			`pkg/odd/back\slash.go`,
			"./pkg/odd/trail.go ",
		})
		if len(shards) != 1 || len(shards[0].Files) != 3 {
			t.Fatalf("expected 1 shard with 3 files, got %+v", shards)
		}
		want := []string{"pkg/odd/ lead.go", `pkg/odd/back\slash.go`, "pkg/odd/trail.go "}
		for i, w := range want {
			if shards[0].Files[i] != w {
				t.Fatalf("file[%d]: got %q, want %q", i, shards[0].Files[i], w)
			}
		}
	})
}

func TestAggregateReviewVerdictAndReport(t *testing.T) {
	if got := ParseReviewVerdict("**Verdict**: `REQUEST_CHANGES`"); got != "REQUEST_CHANGES" {
		t.Fatalf("got %q", got)
	}
	if got := ParseReviewVerdict("Verdict: approve"); got != "APPROVE" {
		t.Fatalf("got %q", got)
	}
	if got := ParseReviewVerdict("no verdict line here"); got != "UNKNOWN" {
		t.Fatalf("got %q", got)
	}
	if got := ParseReviewVerdict("**Verdict**: `COMMENT` — minor nits, will approve after fix"); got != "COMMENT" {
		t.Fatalf("expected COMMENT (not APPROVE), got %q", got)
	}
	if got := ParseReviewVerdict("**Verdict**: `INCOMPLETE`"); got != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE, got %q", got)
	}

	approve := ReviewShardOutcome{Shard: ReviewShard{Index: 1, Total: 2, Module: "a", Files: []string{"a/1.go"}}, Status: "completed", Verdict: "APPROVE"}
	comment := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "completed", Verdict: "COMMENT"}
	failed := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "timed_out", Verdict: "UNKNOWN", TimedOut: true, ExitCode: -1, ErrorMessage: "deadline exceeded"}
	reqChanges := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "completed", Verdict: "REQUEST_CHANGES", FinalText: "**Verdict**: `REQUEST_CHANGES`"}

	if got := AggregateReviewVerdict([]ReviewShardOutcome{approve, approve}); got != "APPROVE" {
		t.Fatalf("expected APPROVE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{approve, comment}); got != "COMMENT" {
		t.Fatalf("expected COMMENT, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{approve, failed}); got != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{failed, reqChanges}); got != "REQUEST_CHANGES" {
		t.Fatalf("expected REQUEST_CHANGES to take precedence, got %q", got)
	}
	if !HasIncompleteReviewShards([]ReviewShardOutcome{failed, reqChanges}) {
		t.Fatal("expected HasIncompleteReviewShards to report true when a shard timed out")
	}
	if HasIncompleteReviewShards([]ReviewShardOutcome{approve, comment}) {
		t.Fatal("expected HasIncompleteReviewShards to report false when all shards completed")
	}
	bounded := formatBoundedShardFileList([]string{"pkg/a/file1.go", "pkg/a/file2.go", "pkg/a/file3.go"}, 32)
	if !strings.Contains(bounded, "more files omitted") {
		t.Fatalf("expected bounded shard file list truncation marker, got %q", bounded)
	}

	report := FormatShardedReviewReport("REQUEST_CHANGES", []ReviewShardOutcome{approve, reqChanges})
	for _, want := range []string{"**Verdict**: `REQUEST_CHANGES`", "`a`", "`b`", "Shard 1/2", "Shard 2/2"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
}

func TestCollectReviewTargetFilesAndPrepareShardReview(t *testing.T) {
	wsRoot := t.TempDir()
	repo := filepath.Join(wsRoot, "local", "owner", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	write("pkg/alpha/a.go", "package alpha\n")
	write("pkg/beta/b.go", "package beta\n")
	run("add", ".")
	run("commit", "-m", "init")

	run("checkout", "-b", "feat")
	write("pkg/alpha/a.go", "package alpha\nvar A = 1\n")
	write("pkg/beta/b.go", "package beta\nvar B = 2\n")
	run("add", ".")
	run("commit", "-m", "feat changes")

	eng, err := NewEngine(config.SubagentConfig{Enabled: true, ReviewEnabled: true, Runtime: "direct"}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	ctx := context.Background()
	fullOpts := ReviewPrepareOptions{Mode: "full", Project: "local/owner/repo", RepoRoot: repo}
	fullPrep, err := eng.PrepareReview(ctx, fullOpts)
	if err != nil {
		t.Fatalf("PrepareReview(full): %v", err)
	}
	defer fullPrep.Cleanup()
	fullFiles, err := eng.CollectReviewTargetFiles(ctx, fullPrep, fullOpts)
	if err != nil {
		t.Fatalf("CollectReviewTargetFiles(full): %v", err)
	}
	if len(fullFiles) != 2 {
		t.Fatalf("expected 2 full files, got %v", fullFiles)
	}

	diffOpts := ReviewPrepareOptions{Mode: "diff", Project: "local/owner/repo", RepoRoot: repo, BaseRef: "main", HeadRef: "feat"}
	diffPrep, err := eng.PrepareReview(ctx, diffOpts)
	if err != nil {
		t.Fatalf("PrepareReview(diff): %v", err)
	}
	defer diffPrep.Cleanup()
	diffFiles, err := eng.CollectReviewTargetFiles(ctx, diffPrep, diffOpts)
	if err != nil {
		t.Fatalf("CollectReviewTargetFiles(diff): %v", err)
	}
	shards := PlanReviewShards(diffFiles)
	if len(shards) != 2 {
		t.Fatalf("expected 2 diff shards, got %+v", shards)
	}
	sp := eng.PrepareShardReview(ctx, diffPrep, shards[0], diffOpts)
	if !strings.Contains(sp.DiffPatch, "pkg/alpha/a.go") || strings.Contains(sp.DiffPatch, "pkg/beta/b.go") {
		t.Fatalf("expected shard diff patch scoped only to pkg/alpha/a.go, got:\n%s", sp.DiffPatch)
	}
	if !strings.Contains(sp.ChangeSummary, "pkg/beta/b.go") {
		t.Fatalf("expected global ChangeSummary to retain pkg/beta/b.go for cross-module context, got:\n%s", sp.ChangeSummary)
	}
}

func TestCollectReviewTargetFiles_SpecialNamesAndUntracked(t *testing.T) {
	wsRoot := t.TempDir()
	repo := filepath.Join(wsRoot, "local", "owner", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	write("pkg/base/init.go", "package base\n")
	run("add", ".")
	run("commit", "-m", "init")

	write("pkg/café/a.go", "package cafe\n")
	write("pkg/glob/file[1].go", "package glob\n")
	run("add", "pkg/café/a.go", "pkg/glob/file[1].go")
	write("pkg/new/untracked.go", "package newpkg\n")

	eng, err := NewEngine(config.SubagentConfig{Enabled: true, ReviewEnabled: true, Runtime: "direct"}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	ctx := context.Background()
	diffOpts := ReviewPrepareOptions{Mode: "diff", Project: "local/owner/repo", RepoRoot: repo}
	prep, err := eng.PrepareReview(ctx, diffOpts)
	if err != nil {
		t.Fatalf("PrepareReview(diff): %v", err)
	}
	defer prep.Cleanup()

	files, err := eng.CollectReviewTargetFiles(ctx, prep, diffOpts)
	if err != nil {
		t.Fatalf("CollectReviewTargetFiles(diff): %v", err)
	}
	gotSet := make(map[string]bool, len(files))
	for _, f := range files {
		gotSet[f] = true
	}
	for _, want := range []string{"pkg/café/a.go", "pkg/glob/file[1].go", "pkg/new/untracked.go"} {
		if !gotSet[want] {
			t.Fatalf("expected %q in collected files, got %v", want, files)
		}
	}

	pathspecs := buildLiteralShardPathspecs([]string{"pkg/glob/file[1].go", "pkg/café/a.go"}, nil)
	for i, want := range []string{":(literal)pkg/glob/file[1].go", ":(literal)pkg/café/a.go"} {
		if pathspecs[i] != want {
			t.Fatalf("pathspec[%d]: got %q, want %q", i, pathspecs[i], want)
		}
	}

	withExcludes := buildLiteralShardPathspecs([]string{"pkg/glob/file[1].go"}, []string{"vendor/"})
	wantExcludes := []string{":(literal)pkg/glob/file[1].go", ":(exclude)vendor/"}
	if len(withExcludes) != len(wantExcludes) {
		t.Fatalf("withExcludes length: got %v, want %v", withExcludes, wantExcludes)
	}
	for i, w := range wantExcludes {
		if withExcludes[i] != w {
			t.Fatalf("withExcludes[%d]: got %q, want %q", i, withExcludes[i], w)
		}
	}

	sp := eng.PrepareShardReview(ctx, prep, ReviewShard{Index: 1, Total: 1, Module: "pkg/glob", Files: []string{"pkg/glob/file[1].go"}}, diffOpts)
	if !strings.Contains(sp.DiffPatch, "pkg/glob/file[1].go") || strings.Contains(sp.DiffPatch, "pkg/café/a.go") {
		t.Fatalf("expected literal shard diff patch scoped only to pkg/glob/file[1].go, got:\n%s", sp.DiffPatch)
	}

	prepWithExcludes := *prep
	prepWithExcludes.ExcludePaths = []string{"vendor/"}
	spEx := eng.PrepareShardReview(ctx, &prepWithExcludes, ReviewShard{Index: 1, Total: 1, Module: "pkg/glob", Files: []string{"pkg/glob/file[1].go"}}, diffOpts)
	if !strings.Contains(spEx.DiffPatch, "pkg/glob/file[1].go") || strings.Contains(spEx.DiffPatch, "pkg/café/a.go") {
		t.Fatalf("expected shard diff patch with exclude_paths scoped ONLY to pkg/glob/file[1].go, got:\n%s", spEx.DiffPatch)
	}
}
