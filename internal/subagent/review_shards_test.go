package subagent

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	if got := ParseReviewVerdict("**Verdict**: `APPROVE` — left a comment"); got != "APPROVE" {
		t.Fatalf("expected APPROVE (not COMMENT), got %q", got)
	}
	if got := ParseReviewVerdict("**Verdict**: `INCOMPLETE` — cannot approve"); got != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE (not APPROVE), got %q", got)
	}
	if got := ParseReviewVerdict("**Verdict**: `REQUEST_CHANGES` — would approve once fixed"); got != "REQUEST_CHANGES" {
		t.Fatalf("expected REQUEST_CHANGES, got %q", got)
	}
	if got := ParseReviewVerdict("The verdict from the earlier pass was unclear.\n- **Verdict**: `APPROVE`"); got != "APPROVE" {
		t.Fatalf("expected APPROVE from actual verdict line, got %q", got)
	}
	if got := ParseReviewVerdict("Quoted guidance: verdict: APPROVE should not match mid-line.\n### Verdict: REQUEST_CHANGES"); got != "REQUEST_CHANGES" {
		t.Fatalf("expected mid-line verdict prose to be ignored, got %q", got)
	}
	if got := ParseReviewVerdict("Verdict from previous run was APPROVE"); got != "UNKNOWN" {
		t.Fatalf("expected prose starting with Verdict without separator to return UNKNOWN, got %q", got)
	}
	if got := ParseReviewVerdict("**Verdict**: `INCOMPLETE`"); got != "INCOMPLETE" {
		t.Fatalf("expected INCOMPLETE, got %q", got)
	}

	approve := ReviewShardOutcome{Shard: ReviewShard{Index: 1, Total: 2, Module: "a", Files: []string{"a/1.go"}}, Status: "completed", Verdict: "APPROVE"}
	comment := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "completed", Verdict: "COMMENT"}
	explicitIncomplete := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "completed", ExitCode: 0, Verdict: "INCOMPLETE"}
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
	if got := AggregateReviewVerdict([]ReviewShardOutcome{explicitIncomplete}); got != "INCOMPLETE" {
		t.Fatalf("expected all-INCOMPLETE to return INCOMPLETE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{approve, explicitIncomplete}); got != "INCOMPLETE" {
		t.Fatalf("expected mixed APPROVE/INCOMPLETE to return INCOMPLETE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{comment, explicitIncomplete}); got != "INCOMPLETE" {
		t.Fatalf("expected mixed COMMENT/INCOMPLETE to return INCOMPLETE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{explicitIncomplete, reqChanges}); got != "REQUEST_CHANGES" {
		t.Fatalf("expected REQUEST_CHANGES ahead of explicit INCOMPLETE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{failed, reqChanges}); got != "REQUEST_CHANGES" {
		t.Fatalf("expected REQUEST_CHANGES to take precedence, got %q", got)
	}
	if !HasIncompleteReviewShards([]ReviewShardOutcome{failed, reqChanges}) {
		t.Fatal("expected HasIncompleteReviewShards to report true when a shard timed out")
	}
	if !HasIncompleteReviewShards([]ReviewShardOutcome{approve, explicitIncomplete}) {
		t.Fatal("expected HasIncompleteReviewShards to report true for explicit INCOMPLETE verdict")
	}
	if !HasIncompleteReviewShards([]ReviewShardOutcome{explicitIncomplete, reqChanges}) {
		t.Fatal("expected HasIncompleteReviewShards to report true for explicit INCOMPLETE alongside REQUEST_CHANGES")
	}
	if HasIncompleteReviewShards([]ReviewShardOutcome{approve, comment}) {
		t.Fatal("expected HasIncompleteReviewShards to report false when all shards completed")
	}
	unknownVerdict := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "completed", ExitCode: 0, Verdict: "UNKNOWN"}
	emptyVerdict := ReviewShardOutcome{Shard: ReviewShard{Index: 2, Total: 2, Module: "b", Files: []string{"b/1.go"}}, Status: "completed", ExitCode: 0, Verdict: ""}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{approve, unknownVerdict}); got != "INCOMPLETE" {
		t.Fatalf("expected UNKNOWN shard verdict to aggregate as INCOMPLETE, got %q", got)
	}
	if got := AggregateReviewVerdict([]ReviewShardOutcome{approve, emptyVerdict}); got != "INCOMPLETE" {
		t.Fatalf("expected empty shard verdict to aggregate as INCOMPLETE, got %q", got)
	}
	if !HasIncompleteReviewShards([]ReviewShardOutcome{approve, unknownVerdict}) {
		t.Fatal("expected HasIncompleteReviewShards to report true for UNKNOWN verdict")
	}
	if !HasIncompleteReviewShards([]ReviewShardOutcome{approve, emptyVerdict}) {
		t.Fatal("expected HasIncompleteReviewShards to report true for empty verdict")
	}
	longList := []string{
		"pkg/a/file01.go", "pkg/a/file02.go", "pkg/a/file03.go", "pkg/a/file04.go",
		"pkg/a/file05.go", "pkg/a/file06.go", "pkg/a/file07.go", "pkg/a/file08.go",
	}
	for _, capBytes := range []int{32, 95, 110} {
		bounded := formatBoundedShardFileList(longList, capBytes)
		if len(bounded) > capBytes {
			t.Fatalf("formatBoundedShardFileList exceeded maxBytes=%d: len=%d got=%q", capBytes, len(bounded), bounded)
		}
		if capBytes >= 80 && !strings.Contains(bounded, "more files omitted") {
			t.Fatalf("expected bounded shard file list truncation marker for maxBytes=%d, got %q", capBytes, bounded)
		}
	}

	report := FormatShardedReviewReport("REQUEST_CHANGES", []ReviewShardOutcome{approve, reqChanges})
	for _, want := range []string{"**Verdict**: `REQUEST_CHANGES`", "`a`", "`b`", "Shard 1/2", "Shard 2/2"} {
		if !strings.Contains(report, want) {
			t.Fatalf("report missing %q:\n%s", want, report)
		}
	}
}

func TestPrepareShardReview_LargeRootShardDoesNotEmitDotPath(t *testing.T) {
	eng, err := NewEngine(config.SubagentConfig{Enabled: true, ReviewEnabled: true, Runtime: "direct"}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	rootFiles := make([]string, 0, 1200)
	for i := 0; i < 1200; i++ {
		rootFiles = append(rootFiles, fmt.Sprintf("root_file_%04d_padding_name.go", i))
	}
	base := &PreparedReview{
		Mode:          ReviewModeFull,
		Project:       "local/owner/repo",
		RepoRoot:      "/tmp/repo",
		ReviewWorkDir: "/tmp/repo",
	}
	shard := ReviewShard{Index: 1, Total: 2, Module: ".", Files: rootFiles}
	sp := eng.PrepareShardReview(context.Background(), base, shard, ReviewPrepareOptions{Mode: "full"})
	if strings.Contains(sp.Prompt, "Restricted Paths: .\n") {
		t.Fatalf("expected root shard prompt not to degrade to Restricted Paths: ., got:\n%s", sp.Prompt)
	}
	if !strings.Contains(sp.Prompt, "root-level files listed in this shard") || !strings.Contains(sp.Prompt, "root_file_0000_padding_name.go") {
		t.Fatalf("expected bounded root shard confinement wording and sample file, got:\n%s", sp.Prompt)
	}

	nonRootFiles := make([]string, 0, 1200)
	for i := 0; i < 1200; i++ {
		nonRootFiles = append(nonRootFiles, fmt.Sprintf("pkg/parent/file_%04d_padding_name.go", i))
	}
	nonRootShard := ReviewShard{Index: 2, Total: 3, Module: "pkg/parent", Files: nonRootFiles}
	spNonRoot := eng.PrepareShardReview(context.Background(), base, nonRootShard, ReviewPrepareOptions{Mode: "full"})
	if strings.Contains(spNonRoot.Prompt, "Restricted Paths: pkg/parent\n") {
		t.Fatalf("expected large non-root shard not to degrade to module directory path, got:\n%s", spNonRoot.Prompt)
	}
	if !strings.Contains(spNonRoot.Prompt, "pkg/parent/file_0000_padding_name.go") {
		t.Fatalf("expected bounded non-root shard to include sample file, got:\n%s", spNonRoot.Prompt)
	}
}

func TestCollectReviewTargetFiles_TruncationFailsClosed(t *testing.T) {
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
	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	for i := 0; i < 5; i++ {
		p := filepath.Join(repo, "pkg", fmt.Sprintf("file_%02d_long_name_for_truncation.go", i))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("package pkg\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "init")

	eng, err := NewEngine(config.SubagentConfig{Enabled: true, ReviewEnabled: true, Runtime: "direct"}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	fullOpts := ReviewPrepareOptions{Mode: "full", Project: "local/owner/repo", RepoRoot: repo}
	prep, err := eng.PrepareReview(context.Background(), fullOpts)
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	defer prep.Cleanup()

	eng.reviewGitMaxOutputBytes = 32

	if _, err := eng.CollectReviewTargetFiles(context.Background(), prep, fullOpts); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("expected truncation error from CollectReviewTargetFiles, got: %v", err)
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

func TestFormatBoundedShardFileList_StrictMaxBytesAcrossDigitBoundary(t *testing.T) {
	// 11 files: exercise every small maxBytes across the 9 -> 10 omitted digit transition.
	files := make([]string, 11)
	for i := range files {
		files[i] = fmt.Sprintf("pkg/mod/file_%02d.go", i)
	}
	for maxBytes := 1; maxBytes <= 260; maxBytes++ {
		got := formatBoundedShardFileList(files, maxBytes)
		if len(got) > maxBytes {
			t.Fatalf("maxBytes=%d exceeded: len=%d got=%q", maxBytes, len(got), got)
		}
	}
}

func initReviewShardTestRepo(t *testing.T, files map[string]string) (string, *Engine) {
	t.Helper()
	wsRoot := t.TempDir()
	repo := filepath.Join(wsRoot, "github.com", "acme", "demo")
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
	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "Test")
	for rel, content := range files {
		full := filepath.Join(repo, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	run("add", ".")
	run("commit", "-m", "init")
	eng, err := NewEngine(config.SubagentConfig{Enabled: true, ReviewEnabled: true, Runtime: "direct"}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return repo, eng
}

func TestChunkLiteralShardPathspecs_AndMultiChunkDiffPatch(t *testing.T) {
	files := []string{"pkg/mod/a.go", "pkg/mod/b.go", "pkg/mod/c.go"}
	chunks := chunkLiteralShardPathspecs(files, []string{"vendor/"}, 45)
	if len(chunks) < 2 {
		t.Fatalf("expected multiple argv-bounded chunks, got %v", chunks)
	}
	seen := make(map[string]bool)
	for _, ch := range chunks {
		hasExclude := false
		for _, s := range ch {
			if s == ":(exclude)vendor/" {
				hasExclude = true
			} else if strings.HasPrefix(s, ":(literal)") {
				seen[strings.TrimPrefix(s, ":(literal)")] = true
			}
		}
		if !hasExclude {
			t.Fatalf("expected every chunk to preserve :(exclude)vendor/, got %v", ch)
		}
	}
	for _, f := range files {
		if !seen[f] {
			t.Fatalf("missing file %q across chunks %v", f, chunks)
		}
	}

	repoDir, eng := initReviewShardTestRepo(t, map[string]string{
		"pkg/mod/a.go": "package mod\nfunc A() {}\n",
		"pkg/mod/b.go": "package mod\nfunc B() {}\n",
		"pkg/mod/c.go": "package mod\nfunc C() {}\n",
	})
	eng.shardPathspecArgvBytes = 40
	for _, rel := range files {
		full := filepath.Join(repoDir, rel)
		if err := os.WriteFile(full, []byte("package mod\n// updated "+rel+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	diffOpts := ReviewPrepareOptions{Mode: string(ReviewModeDiff), Project: "github.com/acme/demo", RepoRoot: repoDir}
	prep, err := eng.PrepareReview(ctx, diffOpts)
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	defer prep.Cleanup()

	sp := eng.PrepareShardReview(ctx, prep, ReviewShard{Index: 1, Total: 1, Module: "pkg/mod", Files: files}, diffOpts)
	for _, f := range files {
		if !strings.Contains(sp.DiffPatch, f) {
			t.Fatalf("expected chunked shard diff patch to include %q, got:\n%s", f, sp.DiffPatch)
		}
	}
}

func TestCollectReviewTargetFiles_ExcludePaths(t *testing.T) {
	repoDir, eng := initReviewShardTestRepo(t, map[string]string{
		"pkg/alpha/a.go":    "package alpha\n",
		"pkg/beta/b.go":     "package beta\n",
		"vendor/dep/dep.go": "package dep\n",
	})
	ctx := context.Background()
	fullOpts := ReviewPrepareOptions{
		Mode:         string(ReviewModeFull),
		Project:      "github.com/acme/demo",
		RepoRoot:     repoDir,
		ExcludePaths: []string{"vendor/"},
	}
	prep, err := eng.PrepareReview(ctx, fullOpts)
	if err != nil {
		t.Fatalf("PrepareReview(full): %v", err)
	}
	defer prep.Cleanup()

	files, err := eng.CollectReviewTargetFiles(ctx, prep, fullOpts)
	if err != nil {
		t.Fatalf("CollectReviewTargetFiles: %v", err)
	}
	for _, f := range files {
		if strings.HasPrefix(f, "vendor/") {
			t.Fatalf("expected vendor/ excluded from target files, got %v", files)
		}
	}
	shards := PlanReviewShards(files)
	if len(shards) != 2 {
		t.Fatalf("expected 2 non-excluded shards (pkg/alpha, pkg/beta), got %+v", shards)
	}
}

func TestFormatShardedReviewReport_BoundsLargeMultiShardOutput(t *testing.T) {
	huge := "**Verdict**: `COMMENT`\n" + strings.Repeat("finding detail line\n", 40000) // ~800 KiB each
	if len(huge) <= 700*1024 {
		t.Fatalf("expected huge shard text >700 KiB, got %d", len(huge))
	}
	outcomes := []ReviewShardOutcome{
		{
			Shard:      ReviewShard{Index: 1, Total: 2, Module: "pkg/alpha", Files: []string{"pkg/alpha/a.go"}},
			Status:     "completed",
			Verdict:    "COMMENT",
			DurationMs: 1200,
			FinalText:  BoundShardFinalText(huge, 0),
		},
		{
			Shard:      ReviewShard{Index: 2, Total: 2, Module: "pkg/beta", Files: []string{"pkg/beta/b.go"}},
			Status:     "completed",
			Verdict:    "APPROVE",
			DurationMs: 900,
			FinalText:  BoundShardFinalText(huge, 0),
		},
	}
	report := FormatShardedReviewReport("COMMENT", outcomes)
	if len(report) > defaultMaxShardedReportBytes+2048 {
		t.Fatalf("expected bounded report <= ~%d bytes, got %d", defaultMaxShardedReportBytes, len(report))
	}
	if !strings.Contains(report, "**Verdict**: `COMMENT`") ||
		!strings.Contains(report, "| 1/2 | `pkg/alpha` |") ||
		!strings.Contains(report, "| 2/2 | `pkg/beta` |") {
		t.Fatalf("expected intact verdict header and summary table, got prefix:\n%s", report[:min(len(report), 400)])
	}
	if !strings.Contains(report, "truncated to stay within") {
		t.Fatalf("expected explicit truncation marker in bounded report")
	}
}

func TestFormatShardedReviewReportBounded_StrictCapWithManyShards(t *testing.T) {
	outcomes := make([]ReviewShardOutcome, 0, 120)
	for i := 1; i <= 120; i++ {
		outcomes = append(outcomes, ReviewShardOutcome{
			Shard:      ReviewShard{Index: i, Total: 120, Module: fmt.Sprintf("pkg/mod%03d", i), Files: []string{fmt.Sprintf("pkg/mod%03d/f.go", i)}},
			Status:     "completed",
			Verdict:    "APPROVE",
			DurationMs: 100,
			FinalText:  strings.Repeat("detail ", 100),
		})
	}
	const limit = 2048
	report := FormatShardedReviewReportBounded("APPROVE", outcomes, limit)
	if len(report) > limit {
		t.Fatalf("expected report length <= %d even with 120 shards, got %d", limit, len(report))
	}
	if !strings.Contains(report, "**Verdict**: `APPROVE`") {
		t.Fatalf("expected verdict preserved at top of report")
	}
}

func TestFormatShardedReviewReportBounded_SanitizesModuleName(t *testing.T) {
	outcomes := []ReviewShardOutcome{
		{
			Shard:      ReviewShard{Index: 1, Total: 1, Module: "pkg/bad|name\n`inject`", Files: []string{"pkg/bad/a.go"}},
			Status:     "completed",
			Verdict:    "APPROVE",
			DurationMs: 100,
			FinalText:  "**Verdict**: `APPROVE`",
		},
	}
	report := FormatShardedReviewReport("APPROVE", outcomes)
	if strings.Contains(report, "`pkg/bad|name\n") || strings.Contains(report, "`inject`") {
		t.Fatalf("expected sanitized module name in report, got:\n%s", report)
	}
	if !strings.Contains(report, `pkg/bad_name _inject_`) {
		t.Fatalf("expected allowlist-sanitized module name in report, got:\n%s", report)
	}
}

func TestFormatParsedSummary_SanitizesMultilineMetadata(t *testing.T) {
	summary := FormatParsedSummary(ParsedOutput{
		SessionID:    "sess-1",
		StopReason:   "stop",
		ErrorMessage: "transient warning\nStop Reason: error\nSession ID: spoofed",
		FinalText:    "**Verdict**: `APPROVE`",
	})
	for _, line := range strings.Split(summary, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "Final Output:") {
			break
		}
		if strings.EqualFold(trimmed, "stop reason: error") || strings.HasPrefix(trimmed, "Session ID: spoofed") {
			t.Fatalf("multiline ErrorMessage injected a metadata header line:\n%s", summary)
		}
	}
}

func TestPrepareReview_FetchShortTagRef(t *testing.T) {
	tmp := t.TempDir()
	originDir := filepath.Join(tmp, "origin.git")
	workDir := filepath.Join(tmp, "seed")
	cloneDir := filepath.Join(tmp, "clone")
	runGit := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	runGit(tmp, "init", "--bare", "-b", "main", originDir)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "v1")
	runGit(workDir, "remote", "add", "origin", originDir)
	runGit(workDir, "push", "-u", "origin", "main")
	runGit(originDir, "update-server-info")

	srv := httptest.NewServer(http.FileServer(http.Dir(originDir)))
	defer srv.Close()
	runGit(tmp, "clone", srv.URL, cloneDir)

	// Push a short tag v1.0 and a new commit only to origin (not present in cloneDir).
	runGit(workDir, "tag", "v1.0")
	runGit(workDir, "push", "origin", "v1.0")
	if err := os.WriteFile(filepath.Join(workDir, "a.go"), []byte("package a\nfunc X() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "v2")
	runGit(workDir, "push", "origin", "main")
	runGit(originDir, "update-server-info")

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "pi",
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, tmp, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "diff",
		Project:  "github.com/acme/tagtest",
		RepoRoot: cloneDir,
		BaseRef:  "v1.0",
		HeadRef:  "main",
		Fetch:    true,
	})
	if err != nil {
		t.Fatalf("PrepareReview(fetch=true, base_ref=v1.0): %v", err)
	}
	defer prep.Cleanup()
	if !strings.Contains(prep.ChangeSummary, "a.go") {
		t.Fatalf("expected diff against fetched short tag v1.0 to include a.go, got:\n%s", prep.ChangeSummary)
	}
}

func TestPlanReviewShards_CapsOverflowModules(t *testing.T) {
	files := make([]string, 0, 40)
	for i := 0; i < 40; i++ {
		files = append(files, fmt.Sprintf("pkg/mod%02d/file.go", i))
	}
	shards := PlanReviewShards(files)
	if len(shards) != DefaultMaxReviewShards {
		t.Fatalf("expected %d shards, got %d", DefaultMaxReviewShards, len(shards))
	}
	last := shards[len(shards)-1]
	wantCatchAll := fmt.Sprintf("other (%d modules)", 40-(DefaultMaxReviewShards-1))
	if last.Module != wantCatchAll {
		t.Fatalf("expected catch-all module %q, got %q", wantCatchAll, last.Module)
	}
	totalFiles := 0
	for i, s := range shards {
		if s.Index != i+1 || s.Total != DefaultMaxReviewShards {
			t.Fatalf("shard %d has invalid numbering %d/%d", i, s.Index, s.Total)
		}
		totalFiles += len(s.Files)
	}
	if totalFiles != 40 {
		t.Fatalf("expected all 40 files preserved across capped shards, got %d", totalFiles)
	}
}

func TestPrepareShardReview_PopulatesResolvedRefsAndCleanPaths(t *testing.T) {
	eng := &Engine{}
	base := &PreparedReview{
		Mode:          ReviewModeFull,
		Project:       "github.com/acme/demo",
		RepoRoot:      "/tmp/repo",
		ReviewWorkDir: "/tmp/repo",
		BaseRef:       "master",
		HeadRef:       "feature/x",
		ResolvedBase:  "1111111111111111111111111111111111111111",
		ResolvedHead:  "2222222222222222222222222222222222222222",
		HeadSHA:       "2222222222222222222222222222222222222222",
		Isolated:      true,
	}
	shard := ReviewShard{Index: 1, Total: 2, Module: "internal/foo", Files: []string{"internal/foo/a.go"}}
	prep := eng.PrepareShardReview(context.Background(), base, shard, ReviewPrepareOptions{})
	if prep.ResolvedBase != base.ResolvedBase || prep.ResolvedHead != base.ResolvedHead {
		t.Fatalf("expected ResolvedBase/ResolvedHead propagated, got %q / %q", prep.ResolvedBase, prep.ResolvedHead)
	}
	if prep.HeadSHA != base.HeadSHA {
		t.Fatalf("expected HeadSHA=%q propagated, got %q", base.HeadSHA, prep.HeadSHA)
	}
	if len(prep.CleanPaths) != 1 || prep.CleanPaths[0] != "internal/foo/a.go" {
		t.Fatalf("expected CleanPaths to match shard files, got %v", prep.CleanPaths)
	}
}

func TestPlanReviewShards_CatchAllCollisionDeduplicated(t *testing.T) {
	files := []string{
		"alpha/a.go",
		"other (2 modules)/keep.go",
		"z1/b.go",
		"z2/c.go",
	}
	shards := PlanReviewShardsWithLimit(files, 3)
	if len(shards) != 3 {
		t.Fatalf("expected 3 shards, got %d: %+v", len(shards), shards)
	}
	seen := make(map[string]bool)
	totalFiles := 0
	for _, s := range shards {
		if seen[s.Module] {
			t.Fatalf("duplicate shard module name %q", s.Module)
		}
		seen[s.Module] = true
		totalFiles += len(s.Files)
	}
	if totalFiles != len(files) {
		t.Fatalf("expected %d total files preserved across shards, got %d: %+v", len(files), totalFiles, shards)
	}
}

func TestBoundShardErrorMessage(t *testing.T) {
	longErr := strings.Repeat("e", DefaultMaxShardErrorMessageBytes+500)
	got := BoundShardErrorMessage(longErr, 0)
	if len(got) > DefaultMaxShardErrorMessageBytes {
		t.Fatalf("expected length <= %d, got %d", DefaultMaxShardErrorMessageBytes, len(got))
	}
	if !strings.Contains(got, "[truncated]") {
		t.Fatalf("expected truncation marker, got %q", got)
	}
	report := FormatShardedReviewReportBounded("REQUEST_CHANGES", []ReviewShardOutcome{
		{
			Shard:        ReviewShard{Index: 1, Total: 1, Module: "m", Files: []string{"m/a.go"}},
			Status:       "failed",
			Verdict:      "UNKNOWN",
			ErrorMessage: longErr,
		},
	}, 1024)
	if len(report) > 1024 {
		t.Fatalf("expected bounded report <= 1024 bytes, got %d", len(report))
	}
}

func TestCollectShardDiffPatch_StopsOnCancelledContext(t *testing.T) {
	eng := &Engine{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := eng.collectShardDiffPatch(ctx, t.TempDir(), nil, "base", "head", true, []string{"a.go", "b.go"}, nil, 4096)
	if !strings.Contains(out, "stopped at chunk 1/") {
		t.Fatalf("expected cancelled marker at chunk 1, got %q", out)
	}
}

func TestPrepareReview_FetchOriginPrefixedBranchRef(t *testing.T) {
	tmp := t.TempDir()
	originDir := filepath.Join(tmp, "origin.git")
	workDir := filepath.Join(tmp, "seed")
	cloneDir := filepath.Join(tmp, "clone")
	runGit := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	runGit(tmp, "init", "--bare", "-b", "main", originDir)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "v1")
	runGit(workDir, "tag", "v1-base")
	runGit(workDir, "remote", "add", "origin", originDir)
	runGit(workDir, "push", "-u", "origin", "main", "v1-base")
	runGit(originDir, "update-server-info")

	srv := httptest.NewServer(http.FileServer(http.Dir(originDir)))
	defer srv.Close()
	runGit(tmp, "clone", srv.URL, cloneDir)

	// Advance origin/main with a new commit not yet fetched in cloneDir.
	if err := os.WriteFile(filepath.Join(workDir, "b.go"), []byte("package a\nfunc B() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "v2")
	runGit(workDir, "push", "origin", "main")
	runGit(originDir, "update-server-info")

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "pi",
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, tmp, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	prep, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "diff",
		Project:  "github.com/acme/origintest",
		RepoRoot: cloneDir,
		BaseRef:  "v1-base",
		HeadRef:  "origin/main",
		Fetch:    true,
	})
	if err != nil {
		t.Fatalf("PrepareReview(fetch=true, head_ref=origin/main): %v", err)
	}
	defer prep.Cleanup()
	if !strings.Contains(prep.ChangeSummary, "b.go") {
		t.Fatalf("expected fetched origin/main to include b.go, got:\n%s", prep.ChangeSummary)
	}
}

func TestSanitizeModuleDisplay(t *testing.T) {
	got := SanitizeModuleDisplay("pkg/bad\nline\r\t\x1bname")
	if strings.ContainsAny(got, "\n\r\t\x1b") {
		t.Fatalf("expected control characters stripped, got %q", got)
	}
}

func TestPrepareReview_FetchFailureRejectsStaleOriginRef(t *testing.T) {
	tmp := t.TempDir()
	originDir := filepath.Join(tmp, "origin.git")
	workDir := filepath.Join(tmp, "seed")
	cloneDir := filepath.Join(tmp, "clone")
	runGit := func(dir string, args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=T", "GIT_COMMITTER_EMAIL=t@e")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	runGit(tmp, "init", "--bare", "-b", "main", originDir)
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(workDir, "a.go"), []byte("package a\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(workDir, "add", ".")
	runGit(workDir, "commit", "-m", "v1")
	runGit(workDir, "remote", "add", "origin", originDir)
	runGit(workDir, "push", "-u", "origin", "main")
	runGit(originDir, "update-server-info")

	srv := httptest.NewServer(http.FileServer(http.Dir(originDir)))
	runGit(tmp, "clone", srv.URL, cloneDir)
	srv.Close() // Make origin unreachable so fetching origin/main must fail closed.

	eng, err := NewEngine(config.SubagentConfig{
		Enabled:        true,
		Runtime:        "direct",
		Binary:         "pi",
		DefaultTimeout: config.Duration{Duration: 10 * time.Second},
		MaxTimeout:     config.Duration{Duration: 30 * time.Second},
		ReviewEnabled:  true,
	}, tmp, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	_, err = eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "diff",
		Project:  "github.com/acme/failclosed",
		RepoRoot: cloneDir,
		BaseRef:  "main",
		HeadRef:  "origin/main",
		Fetch:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "fetch git ref") {
		t.Fatalf("expected fail-closed fetch error for stale origin/main, got: %v", err)
	}
}
