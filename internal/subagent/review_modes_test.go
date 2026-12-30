package subagent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workflow"
	"gopkg.in/yaml.v3"
)

func TestNormalizeReviewMode(t *testing.T) {
	cases := []struct {
		in      string
		want    ReviewMode
		wantErr bool
	}{
		{"", ReviewModeDiff, false},
		{"diff", ReviewModeDiff, false},
		{" DIFF ", ReviewModeDiff, false},
		{"full", ReviewModeFull, false},
		{"security", ReviewModeSecurity, false},
		{" Security ", ReviewModeSecurity, false},
		{"arch", ReviewModeArch, false},
		{"ARCH", ReviewModeArch, false},
		{"style", "", true},
		{"unknown", "", true},
	}
	for _, tc := range cases {
		got, err := NormalizeReviewMode(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeReviewMode(%q): expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Fatalf("NormalizeReviewMode(%q): unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("NormalizeReviewMode(%q): got %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateReviewExcludePaths(t *testing.T) {
	valid, err := ValidateReviewExcludePaths([]string{
		"docs/",
		"internal/vendor/*.go",
		"docs", // duplicate after filepath.Clean
		"   ",
	})
	if err != nil {
		t.Fatalf("ValidateReviewExcludePaths valid: unexpected error: %v", err)
	}
	if len(valid) != 2 || valid[0] != "docs" || valid[1] != "internal/vendor/*.go" {
		t.Fatalf("ValidateReviewExcludePaths valid: got %v", valid)
	}

	tooMany := make([]string, maxReviewExcludePaths+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("pkg/f%d.go", i)
	}
	invalidCases := [][]string{
		{"../secret"},
		{"internal/../../secret"},
		{"."},
		{"/etc/passwd"},
		{"-flag"},
		{":(glob)**"},
		{".git/config"},
		{"sub/.GIT/HEAD"},
		{"bad\npath"},
		{"bad\tpath"},
		{"bad\x1bpath"},
		{"bad\x7fpath"},
		{"bad\x00path"},
		{"docs\\..\\secret"},
		{strings.Repeat("a", maxReviewExcludePathLen+1)},
		tooMany,
	}
	for _, tc := range invalidCases {
		if _, err := ValidateReviewExcludePaths(tc); err == nil {
			t.Fatalf("ValidateReviewExcludePaths(%q): expected error", tc)
		}
	}
}

func TestValidateReviewExcludeCategoriesAndSeverity(t *testing.T) {
	cats, err := ValidateReviewExcludeCategories([]string{"Style", "docs.nit", "style", "naming_1", ""})
	if err != nil {
		t.Fatalf("ValidateReviewExcludeCategories valid: unexpected error: %v", err)
	}
	if len(cats) != 3 || cats[0] != "style" || cats[1] != "docs.nit" || cats[2] != "naming_1" {
		t.Fatalf("ValidateReviewExcludeCategories valid: got %v", cats)
	}

	for _, bad := range []string{"bad category", "a/b", "style!", strings.Repeat("x", maxReviewExcludeCatLen+1)} {
		if _, err := ValidateReviewExcludeCategories([]string{bad}); err == nil {
			t.Fatalf("ValidateReviewExcludeCategories(%q): expected error", bad)
		}
	}

	for _, tc := range []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"nit", "nit", false},
		{" Medium ", "medium", false},
		{"BLOCKER", "blocker", false},
		{"critical", "", true},
	} {
		got, err := NormalizeReviewMinSeverity(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeReviewMinSeverity(%q): expected error", tc.in)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeReviewMinSeverity(%q): got (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestBuildReviewPromptModesAndFilters(t *testing.T) {
	secPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:              ReviewModeSecurity,
		Project:           "github.com/example/repo",
		ExcludePaths:      []string{"docs", "testdata/*.txt"},
		ExcludeCategories: []string{"style", "naming"},
		MinSeverity:       "medium",
		ChangeSummary:     "main.go",
	})
	for _, want := range []string{
		"application security reviewer",
		"blocklist-based input/path/URL filtering where structural allowlists are required",
		"Explicitly suppress pure style",
		"- Review Mode: security",
		"- Excluded Paths: docs, testdata/*.txt",
		"- Excluded Categories: style, naming",
		"- Minimum Severity: medium",
		"## Suppression Filters",
		"## Repository Tracked Files Inventory",
	} {
		if !strings.Contains(secPrompt, want) {
			t.Fatalf("security prompt missing %q:\n%s", want, secPrompt)
		}
	}

	archPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:          ReviewModeArch,
		Project:       "github.com/example/repo",
		BaseRef:       "master",
		ChangeSummary: "M main.go",
		DiffPatch:     "+func x() {}",
	})
	for _, want := range []string{
		"principal software architect",
		"- Review Mode: arch",
		"## Changed Files Summary (git)",
		"## Diff Patch (git)",
	} {
		if !strings.Contains(archPrompt, want) {
			t.Fatalf("arch diff prompt missing %q:\n%s", want, archPrompt)
		}
	}

	// Backward compatibility: empty mode defaults to diff without Suppression Filters section.
	diffPrompt := BuildReviewPrompt(ReviewPromptInput{
		Project:       "github.com/example/repo",
		ChangeSummary: "M main.go",
	})
	if !strings.Contains(diffPrompt, "- Review Mode: diff") || strings.Contains(diffPrompt, "## Suppression Filters") {
		t.Fatalf("unexpected default diff prompt:\n%s", diffPrompt)
	}
	for _, want := range []string{
		"Audit for anti-patterns",
		"- **Anti-Patterns**:",
		"- **Why: Dispositions**:",
	} {
		if !strings.Contains(diffPrompt, want) {
			t.Fatalf("default diff prompt missing %q:\n%s", want, diffPrompt)
		}
	}
}

func TestPrepareReviewSecurityAndArch(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "master")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.MkdirAll(filepath.Join(repoDir, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "guide.md"), []byte("# Guide\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main.go", "docs/guide.md")
	runGit("commit", "-m", "init")

	eng := &Engine{workspaceRoot: root, output: security.NewOutputProcessor("", 0, nil)}
	ctx := context.Background()

	// Invalid exclude path rejected before git operations.
	if _, err := eng.PrepareReview(ctx, ReviewPrepareOptions{
		Mode:         "security",
		RepoRoot:     repoDir,
		ExcludePaths: []string{"../escape"},
	}); err == nil {
		t.Fatal("expected error for invalid exclude_paths")
	}

	// Security mode without base_ref runs repository inventory scope and excludes docs/.
	secPrep, err := eng.PrepareReview(ctx, ReviewPrepareOptions{
		Mode:              "security",
		Project:           "github.com/example/repo",
		RepoRoot:          repoDir,
		ExcludePaths:      []string{"docs/"},
		ExcludeCategories: []string{"Style"},
		MinSeverity:       "medium",
	})
	if err != nil {
		t.Fatalf("PrepareReview security failed: %v", err)
	}
	defer secPrep.Cleanup()
	if secPrep.Mode != ReviewModeSecurity {
		t.Fatalf("got mode %q, want security", secPrep.Mode)
	}
	if !strings.Contains(secPrep.Prompt, "Repository Tracked Files Inventory") || !strings.Contains(secPrep.Prompt, "Minimum Severity: medium") {
		t.Fatalf("unexpected security prompt:\n%s", secPrep.Prompt)
	}
	if strings.Contains(secPrep.ChangeSummary, "docs/guide.md") || !strings.Contains(secPrep.ChangeSummary, "main.go") {
		t.Fatalf("expected docs/guide.md excluded and main.go kept in inventory, got:\n%s", secPrep.ChangeSummary)
	}

	// Modify both main.go and docs/guide.md; exclude_paths=["docs/"] must omit docs/guide.md from diff summary and patch.
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc helper() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "guide.md"), []byte("# Guide updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Arch mode with base_ref runs diff scope.
	archPrep, err := eng.PrepareReview(ctx, ReviewPrepareOptions{
		Mode:         "arch",
		Project:      "github.com/example/repo",
		RepoRoot:     repoDir,
		BaseRef:      "master",
		ExcludePaths: []string{"docs/"},
	})
	if err != nil {
		t.Fatalf("PrepareReview arch failed: %v", err)
	}
	defer archPrep.Cleanup()
	if archPrep.Mode != ReviewModeArch {
		t.Fatalf("got mode %q, want arch", archPrep.Mode)
	}
	if !strings.Contains(archPrep.Prompt, "Changed Files Summary (git)") || !strings.Contains(archPrep.Prompt, "Excluded Paths: docs") {
		t.Fatalf("unexpected arch prompt:\n%s", archPrep.Prompt)
	}
	if strings.Contains(archPrep.ChangeSummary, "docs/guide.md") || strings.Contains(archPrep.DiffPatch, "docs/guide.md") {
		t.Fatalf("expected docs/guide.md excluded from diff summary/patch:\nsummary=%s\npatch=%s", archPrep.ChangeSummary, archPrep.DiffPatch)
	}
	if !strings.Contains(archPrep.DiffPatch, "func helper()") {
		t.Fatalf("expected main.go diff retained, got:\n%s", archPrep.DiffPatch)
	}

	// Commit changes on a feature branch to test diff-range (master...feature/ex) and
	// clean-tree no-base_ref (git show fallback) exclusion filtering.
	runGit("checkout", "-b", "feature/ex")
	runGit("add", "main.go", "docs/guide.md")
	runGit("commit", "-m", "update main and docs")

	rangePrep, err := eng.PrepareReview(ctx, ReviewPrepareOptions{
		Mode:         "diff",
		Project:      "github.com/example/repo",
		RepoRoot:     repoDir,
		BaseRef:      "master",
		HeadRef:      "feature/ex",
		ExcludePaths: []string{"docs/"},
	})
	if err != nil {
		t.Fatalf("PrepareReview diff range failed: %v", err)
	}
	defer rangePrep.Cleanup()
	if strings.Contains(rangePrep.ChangeSummary, "docs/guide.md") || strings.Contains(rangePrep.DiffPatch, "docs/guide.md") {
		t.Fatalf("expected docs/guide.md excluded from diff range:\nsummary=%s\npatch=%s", rangePrep.ChangeSummary, rangePrep.DiffPatch)
	}
	if !strings.Contains(rangePrep.DiffPatch, "func helper()") {
		t.Fatalf("expected main.go retained in diff range, got:\n%s", rangePrep.DiffPatch)
	}

	showPrep, err := eng.PrepareReview(ctx, ReviewPrepareOptions{
		Mode:         "diff",
		Project:      "github.com/example/repo",
		RepoRoot:     repoDir,
		ExcludePaths: []string{"docs/"},
	})
	if err != nil {
		t.Fatalf("PrepareReview clean-tree show fallback failed: %v", err)
	}
	defer showPrep.Cleanup()
	if strings.Contains(showPrep.ChangeSummary, "docs/guide.md") || strings.Contains(showPrep.DiffPatch, "docs/guide.md") {
		t.Fatalf("expected docs/guide.md excluded from git show fallback:\nsummary=%s\npatch=%s", showPrep.ChangeSummary, showPrep.DiffPatch)
	}
	if !strings.Contains(showPrep.DiffPatch, "func helper()") {
		t.Fatalf("expected main.go retained in git show fallback, got:\n%s", showPrep.DiffPatch)
	}

	// Regression: custom diff/full prompts apply to diff/full modes only; security/arch always use built-in prompts.
	customEng := &Engine{
		workspaceRoot:    root,
		output:           security.NewOutputProcessor("", 0, nil),
		diffReviewPrompt: "CUSTOM_DIFF_PROMPT_MARKER",
		fullReviewPrompt: "CUSTOM_FULL_PROMPT_MARKER",
	}
	for _, tc := range []struct {
		mode        string
		wantPresent string
		wantAbsent  string
	}{
		{"diff", "CUSTOM_DIFF_PROMPT_MARKER", "application security reviewer"},
		{"full", "CUSTOM_FULL_PROMPT_MARKER", "principal software architect"},
		{"security", "application security reviewer", "CUSTOM_DIFF_PROMPT_MARKER"},
		{"arch", "principal software architect", "CUSTOM_FULL_PROMPT_MARKER"},
	} {
		p, err := customEng.PrepareReview(ctx, ReviewPrepareOptions{
			Mode:     tc.mode,
			Project:  "github.com/example/repo",
			RepoRoot: repoDir,
		})
		if err != nil {
			t.Fatalf("PrepareReview(%s) with custom prompts failed: %v", tc.mode, err)
		}
		p.Cleanup()
		if !strings.Contains(p.Prompt, tc.wantPresent) || strings.Contains(p.Prompt, tc.wantAbsent) {
			t.Fatalf("mode %s prompt contract mismatch: want %q, absent %q\n%s", tc.mode, tc.wantPresent, tc.wantAbsent, p.Prompt)
		}
	}
}

func TestBuildGitReviewPathspecs(t *testing.T) {
	if got := buildGitReviewPathspecs(nil, nil); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
	gotExOnly := buildGitReviewPathspecs(nil, []string{"docs", "testdata/*.txt"})
	wantExOnly := []string{".", ":(exclude)docs", ":(exclude)testdata/*.txt"}
	if strings.Join(gotExOnly, "|") != strings.Join(wantExOnly, "|") {
		t.Fatalf("got %v, want %v", gotExOnly, wantExOnly)
	}
	gotBoth := buildGitReviewPathspecs([]string{"internal"}, []string{"internal/vendor"})
	wantBoth := []string{"internal", ":(exclude)internal/vendor"}
	if strings.Join(gotBoth, "|") != strings.Join(wantBoth, "|") {
		t.Fatalf("got %v, want %v", gotBoth, wantBoth)
	}
}

func TestReviewPromptScopeBoundaryGuidance(t *testing.T) {
	requiredSnippets := []string{
		"`Why:`",
		"`Non-goal:`",
		"`Security boundary:`",
		"in the target language's native comment syntax",
		"omit those declared non-goals from `Blocker`/`Medium` findings",
		"never suppress genuine bugs, data races, or violations of the stated boundary itself",
		"note any newly added or narrowed boundary comments in `Summary`",
	}

	for name, tmpl := range map[string]string{
		"reviewScopeBoundaryRule": reviewScopeBoundaryRule,
		"DefaultDiffReviewPrompt": DefaultDiffReviewPrompt,
		"DefaultFullReviewPrompt": DefaultFullReviewPrompt,
	} {
		for _, forbidden := range []string{"//Why:", "// Why:", "// Non-goal:", "// Security boundary:"} {
			if strings.Contains(tmpl, forbidden) {
				t.Fatalf("%s contains Go-specific %q syntax:\n%s", name, forbidden, tmpl)
			}
		}
	}

	for _, mode := range []ReviewMode{ReviewModeDiff, ReviewModeFull, ReviewModeSecurity, ReviewModeArch} {
		prompt := BuildReviewPrompt(ReviewPromptInput{
			Mode:          mode,
			Project:       "github.com/example/repo",
			BaseRef:       "master",
			ChangeSummary: "M internal/security/shell_guard.go",
			DiffPatch:     "+// Non-goal: inline interpreter scanning",
		})
		for _, want := range requiredSnippets {
			if !strings.Contains(prompt, want) {
				t.Fatalf("mode %q built-in prompt missing scope-boundary guidance %q:\n%s", mode, want, prompt)
			}
		}
	}

	// Custom diff and full templates must remain intact without unexpected injection.
	for _, mode := range []ReviewMode{ReviewModeDiff, ReviewModeFull} {
		customPrompt := BuildReviewPrompt(ReviewPromptInput{
			Mode:          mode,
			Project:       "github.com/example/repo",
			Template:      "CUSTOM_ONLY_TEMPLATE",
			ChangeSummary: "M main.go",
		})
		if !strings.Contains(customPrompt, "CUSTOM_ONLY_TEMPLATE") {
			t.Fatalf("mode %q expected custom template to be preserved:\n%s", mode, customPrompt)
		}
		if strings.Contains(customPrompt, "`Security boundary:`") {
			t.Fatalf("mode %q expected custom template not to be mutated with built-in scope-boundary rule:\n%s", mode, customPrompt)
		}
	}
}

func TestConfigExampleReviewPromptsMatchDefaults(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("read config.example.yaml: %v", err)
	}
	var parsed struct {
		Sideload struct {
			Subagent struct {
				ReviewPrompt     string `yaml:"review_prompt"`
				FullReviewPrompt string `yaml:"full_review_prompt"`
			} `yaml:"subagent"`
		} `yaml:"sideload"`
	}
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal config.example.yaml: %v", err)
	}
	if got := strings.TrimSpace(parsed.Sideload.Subagent.ReviewPrompt); got != DefaultDiffReviewPrompt {
		t.Fatalf("config.example.yaml sideload.subagent.review_prompt drifted from DefaultDiffReviewPrompt:\ngot:\n%s\nwant:\n%s", got, DefaultDiffReviewPrompt)
	}
	if got := strings.TrimSpace(parsed.Sideload.Subagent.FullReviewPrompt); got != DefaultFullReviewPrompt {
		t.Fatalf("config.example.yaml sideload.subagent.full_review_prompt drifted from DefaultFullReviewPrompt:\ngot:\n%s\nwant:\n%s", got, DefaultFullReviewPrompt)
	}
}

func TestArchReviewPromptSuppressionAndDesignBranchFence(t *testing.T) {
	for _, want := range []string{
		"Suppress internal language-level",
		"defer to implementation PR",
		"multi-format compatibility pre-parsers over standard libraries",
		"flag over-specified internal interfaces or pseudocode",
	} {
		if !strings.Contains(DefaultArchReviewPrompt, want) {
			t.Fatalf("DefaultArchReviewPrompt missing %q", want)
		}
	}

	designPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:              ReviewModeArch,
		Project:           "github.com/example/repo",
		BranchPhase:       workflow.PhaseDesign,
		ExcludeCategories: []string{"style", "naming"},
		ChangeSummary:     "A docs/design/v0.6.0.md",
	})
	if !strings.Contains(designPrompt, "## Architecture Scope Fence (Design Branch)") || !strings.Contains(designPrompt, DefaultArchDesignFence) {
		t.Fatalf("expected design-branch arch prompt to include scope fence:\n%s", designPrompt)
	}
	if !strings.Contains(designPrompt, "- Excluded Categories: style, naming") {
		t.Fatalf("expected design-branch arch prompt to preserve exclude_categories:\n%s", designPrompt)
	}

	featurePrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:          ReviewModeArch,
		Project:       "github.com/example/repo",
		BranchPhase:   workflow.PhaseFeature,
		ChangeSummary: "M docs/design/v0.6.0.md",
	})
	if strings.Contains(featurePrompt, DefaultArchDesignFence) {
		t.Fatalf("feature-branch arch prompt must not include design scope fence:\n%s", featurePrompt)
	}

	unknownPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:          ReviewModeArch,
		Project:       "github.com/example/repo",
		BranchPhase:   workflow.PhaseUnknown,
		ChangeSummary: "M main.go",
	})
	if strings.Contains(unknownPrompt, DefaultArchDesignFence) {
		t.Fatalf("unknown-phase arch prompt must not include design scope fence:\n%s", unknownPrompt)
	}

	diffPrompt := BuildReviewPrompt(ReviewPromptInput{
		Mode:          ReviewModeDiff,
		Project:       "github.com/example/repo",
		BranchPhase:   workflow.PhaseDesign,
		ChangeSummary: "A docs/design/v0.6.0.md",
	})
	if strings.Contains(diffPrompt, DefaultArchDesignFence) {
		t.Fatalf("diff mode must not include arch design scope fence:\n%s", diffPrompt)
	}
}

func TestPrepareReviewArchBranchPhaseDetection(t *testing.T) {
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "docs", "design"), 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	runGit("init", "-b", "master")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main.go")
	runGit("commit", "-m", "init")

	// Docs-only branch
	runGit("checkout", "-b", "design/spec-only")
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "design", "v0.6.0.md"), []byte("# Spec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "docs/design/v0.6.0.md")
	runGit("commit", "-m", "docs: add spec")

	// Mixed code + docs branch
	runGit("checkout", "-b", "feature/mixed-change", "master")
	if err := os.MkdirAll(filepath.Join(repoDir, "docs", "design"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "docs", "design", "v0.6.0.md"), []byte("# Spec\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "main.go"), []byte("package main\nfunc main() { println(1) }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "feat: mixed")
	runGit("checkout", "master")

	eng := &Engine{workspaceRoot: root, output: security.NewOutputProcessor("", 0, nil)}

	// 1. Explicit head_ref on design/* triggers PhaseDesign fence + preserves exclude_categories.
	prepDesign, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:              "arch",
		Project:           "github.com/acme/repo",
		RepoRoot:          repoDir,
		BaseRef:           "master",
		HeadRef:           "design/spec-only",
		ExcludeCategories: []string{"Style", "naming"},
	})
	if err != nil {
		t.Fatalf("PrepareReview(design/*): %v", err)
	}
	defer prepDesign.Cleanup()
	if prepDesign.BranchPhase != workflow.PhaseDesign || !strings.Contains(prepDesign.Prompt, DefaultArchDesignFence) {
		t.Fatalf("expected design/* arch review to enable fence, BranchPhase=%q", prepDesign.BranchPhase)
	}
	if !strings.Contains(prepDesign.Prompt, "- Excluded Categories: style, naming") {
		t.Fatalf("expected normalized exclude_categories in arch prompt:\n%s", prepDesign.Prompt)
	}

	// 1b. Shard review inherits base.BranchPhase and design scope fence.
	shardDesign := eng.PrepareShardReview(context.Background(), prepDesign, ReviewShard{
		Index: 1, Total: 1, Module: "docs/design", Files: []string{"docs/design/v0.6.0.md"},
	}, ReviewPrepareOptions{Mode: "arch", Project: "github.com/acme/repo", RepoRoot: repoDir})
	if shardDesign.BranchPhase != workflow.PhaseDesign || !strings.Contains(shardDesign.Prompt, DefaultArchDesignFence) {
		t.Fatalf("expected sharded design/* arch review to inherit BranchPhase and fence, got phase=%q", shardDesign.BranchPhase)
	}

	// 2. feature/* branch (even when scoped solely to docs/design/v0.6.0.md) does NOT trigger design fence.
	prepFeature, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "arch",
		Project:  "github.com/acme/repo",
		RepoRoot: repoDir,
		BaseRef:  "master",
		HeadRef:  "feature/mixed-change",
		Paths:    []string{"docs/design/v0.6.0.md"},
	})
	if err != nil {
		t.Fatalf("PrepareReview(feature/*): %v", err)
	}
	defer prepFeature.Cleanup()
	if prepFeature.BranchPhase != workflow.PhaseFeature || strings.Contains(prepFeature.Prompt, DefaultArchDesignFence) {
		t.Fatalf("feature/* branch must not enable design fence, BranchPhase=%q", prepFeature.BranchPhase)
	}
	shardFeature := eng.PrepareShardReview(context.Background(), prepFeature, ReviewShard{
		Index: 1, Total: 1, Module: "docs/design", Files: []string{"docs/design/v0.6.0.md"},
	}, ReviewPrepareOptions{Mode: "arch", Project: "github.com/acme/repo", RepoRoot: repoDir})
	if shardFeature.BranchPhase != workflow.PhaseFeature || strings.Contains(shardFeature.Prompt, DefaultArchDesignFence) {
		t.Fatalf("sharded feature/* arch review must inherit PhaseFeature without design fence, got phase=%q", shardFeature.BranchPhase)
	}

	// 3. Canonical ref prefix refs/heads/design/* triggers PhaseDesign fence.
	prepFullRef, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "arch",
		Project:  "github.com/acme/repo",
		RepoRoot: repoDir,
		HeadRef:  "refs/heads/design/spec-only",
	})
	if err != nil {
		t.Fatalf("PrepareReview(refs/heads/design/*): %v", err)
	}
	defer prepFullRef.Cleanup()
	if prepFullRef.BranchPhase != workflow.PhaseDesign || !strings.Contains(prepFullRef.Prompt, DefaultArchDesignFence) {
		t.Fatalf("expected refs/heads/design/* arch review to enable fence, BranchPhase=%q", prepFullRef.BranchPhase)
	}

	// 4. Active checked-out design/* branch (head_ref omitted) resolves via git symbolic-ref.
	runGit("checkout", "design/spec-only")
	prepCheckout, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "arch",
		Project:  "github.com/acme/repo",
		RepoRoot: repoDir,
		BaseRef:  "master",
	})
	if err != nil {
		t.Fatalf("PrepareReview(active design/* checkout): %v", err)
	}
	defer prepCheckout.Cleanup()
	if prepCheckout.BranchPhase != workflow.PhaseDesign || !strings.Contains(prepCheckout.Prompt, DefaultArchDesignFence) {
		t.Fatalf("expected active design/* checkout to enable fence, BranchPhase=%q", prepCheckout.BranchPhase)
	}

	// 5. Detached HEAD fails closed to PhaseUnknown without design fence.
	runGit("checkout", "--detach", "HEAD")
	prepDetached, err := eng.PrepareReview(context.Background(), ReviewPrepareOptions{
		Mode:     "arch",
		Project:  "github.com/acme/repo",
		RepoRoot: repoDir,
	})
	if err != nil {
		t.Fatalf("PrepareReview(detached HEAD): %v", err)
	}
	defer prepDetached.Cleanup()
	if prepDetached.BranchPhase != workflow.PhaseUnknown || strings.Contains(prepDetached.Prompt, DefaultArchDesignFence) {
		t.Fatalf("detached HEAD must fail closed to PhaseUnknown, got BranchPhase=%q", prepDetached.BranchPhase)
	}
}

func TestDefaultPromptsIncludePolicyGateBoundaryInvariants(t *testing.T) {
	required := []string{
		"checked object == executed object",
		"--local",
		"fail-open early `return nil`",
		"paired allow + deny tests",
	}
	for name, prompt := range map[string]string{
		"DefaultDiffReviewPrompt":     DefaultDiffReviewPrompt,
		"DefaultFullReviewPrompt":     DefaultFullReviewPrompt,
		"DefaultSecurityReviewPrompt": DefaultSecurityReviewPrompt,
	} {
		for _, want := range required {
			if !strings.Contains(prompt, want) {
				t.Fatalf("%s missing policy-gate invariant %q", name, want)
			}
		}
	}
}
