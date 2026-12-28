package task

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestR16_IsRecognizedTestCommandRejectsControlFlowBypass(t *testing.T) {
	rejected := []string{
		"! go test ./...",
		"go test ./... || true",
		"true || go test ./...",
		"go test ./...; true",
		"go test ./...\ntrue",
		"go test ./... | cat",
		"go test ./... &",
		"if go test ./...; then true; fi",
		"set -e\nset +e\ngo test ./...\ntrue",
		"(go test ./...)",
	}
	for _, cmd := range rejected {
		if isRecognizedTestCommand(cmd) {
			t.Fatalf("expected control-flow bypass command %q to be rejected", cmd)
		}
	}

	// Single-step test-evidence contract: `&&` chains and multi-line `set -e` scripts are rejected.
	for _, multi := range []string{
		"cd sub && go test ./... && echo ok",
		"set -euo pipefail\ngofmt -l .\ngo test -race ./...\necho ALL_CHECKS_PASSED",
		"set -o errexit\ngo test ./...\necho done",
	} {
		if isRecognizedTestCommand(multi) {
			t.Fatalf("expected multi-step command %q to be rejected under single-step contract", multi)
		}
	}

	accepted := []string{
		"go test -race -count=1 ./...",
		"bash -c 'go test ./...'",
	}
	for _, cmd := range accepted {
		if !isRecognizedTestCommand(cmd) {
			t.Fatalf("expected legitimate test command %q to be accepted", cmd)
		}
	}
}

func TestR16_CheckTopRelativeMarkdownLinksCommonMarkForms(t *testing.T) {
	repo := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "README.zh-CN.md"), []byte("# 中文\n"), 0o644); err != nil {
		t.Fatalf("write sibling: %v", err)
	}
	doc := strings.Join([]string{
		`[Valid](README.zh-CN.md "Chinese")`,
		`[ValidAngle](<README.zh-CN.md>)`,
		"`[IgnoredInCode](MISSING_CODE.md)`",
		`[BrokenAngle](<MISSING_ANGLE.md>)`,
		`[BrokenTitle](MISSING_TITLE.md "Read me")`,
		`[BrokenSingle](MISSING_SINGLE.md 'Read me')`,
		`[BrokenParen](MISSING_PAREN.md (Read me))`,
		`[BrokenEsc](docs/a\(b\).md)`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte(doc), 0o644); err != nil {
		t.Fatalf("write README.md: %v", err)
	}

	root, err := security.OpenSafeRoot(repo)
	if err != nil {
		t.Fatalf("OpenSafeRoot: %v", err)
	}
	defer func() { _ = root.Close() }()

	broken, err := checkTopRelativeMarkdownLinks(&rootDocSource{root: root}, "README.md")
	if err != nil {
		t.Fatalf("checkTopRelativeMarkdownLinks: %v", err)
	}
	joined := strings.Join(broken, ",")
	for _, want := range []string{"MISSING_ANGLE.md", "MISSING_TITLE.md", "MISSING_SINGLE.md", "MISSING_PAREN.md", "docs/a(b).md"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected broken links %v to include %q", broken, want)
		}
	}
	for _, unexpected := range []string{"README.zh-CN.md", "MISSING_CODE.md"} {
		if strings.Contains(joined, unexpected) {
			t.Fatalf("expected broken links %v NOT to include %q", broken, unexpected)
		}
	}
}

func TestR16_DocsCheckpointEnforcesPublicSurfaceOnUnstagedAndHead(t *testing.T) {
	wsRoot := t.TempDir()
	proj := "github.com/acme/demo"
	repo := filepath.Join(wsRoot, filepath.FromSlash(proj))
	if err := os.MkdirAll(filepath.Join(repo, "internal", "mcp"), 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=tester@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=tester@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}

	runGit("init", "-q")
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# Demo\n"), 0o644); err != nil {
		t.Fatalf("write README: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "api.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatalf("write api.go: %v", err)
	}
	runGit("add", "-A")
	runGit("commit", "-q", "-m", "chore: init")

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{proj}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{DefaultSyncTimeout: 10 * time.Second})
	mgr.controlPolicy = compileControlCLIPolicy(ControlCLIPolicy{
		GitCommitPolicy: GitCommitPolicy{
			Enabled:             true,
			PublicSurfaceGlobs:  []string{"internal/mcp/*.go"},
			DocGlobs:            []string{"README.md"},
			DocsReviewedTrailer: "Docs-Reviewed: no-change",
		},
	})

	// 1) Unstaged public-surface edit with no docs edit must be blocked.
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "api.go"), []byte("package mcp\n// v2\n"), 0o644); err != nil {
		t.Fatalf("modify api.go: %v", err)
	}
	if _, _, err := mgr.verifyCheckpointEvidence(context.Background(), proj, repo, repo, "docs", "", "", EvidenceSourceControlPlane); err == nil || !strings.Contains(err.Error(), "Docs-Reviewed: no-change") {
		t.Fatalf("expected unstaged public-surface edit without docs to fail [docs] gate, got: %v", err)
	}

	// 2) Committed HEAD public-surface edit without docs or trailer must be blocked.
	runGit("add", "internal/mcp/api.go")
	runGit("commit", "-q", "-m", "feat(mcp): api tweak without trailer")
	if _, _, err := mgr.verifyCheckpointEvidence(context.Background(), proj, repo, repo, "docs", "", "", EvidenceSourceControlPlane); err == nil || !strings.Contains(err.Error(), "Docs-Reviewed: no-change") {
		t.Fatalf("expected HEAD public-surface commit without docs/trailer to fail [docs] gate, got: %v", err)
	}

	// 3) Committed HEAD public-surface edit WITH trailing Docs-Reviewed trailer must pass.
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "api.go"), []byte("package mcp\n// v3\n"), 0o644); err != nil {
		t.Fatalf("modify api.go v3: %v", err)
	}
	runGit("add", "internal/mcp/api.go")
	runGit("commit", "-q", "-m", "feat(mcp): internal tweak\n\nDocs-Reviewed: no-change")
	if _, _, err := mgr.verifyCheckpointEvidence(context.Background(), proj, repo, repo, "docs", "", "", EvidenceSourceControlPlane); err != nil {
		t.Fatalf("expected HEAD commit with trailing Docs-Reviewed trailer to pass [docs] gate, got: %v", err)
	}
}

func TestR16_HasTrailerLineRequiresTrailingParagraph(t *testing.T) {
	if hasTrailerLine("feat: x\n\nDocs-Reviewed: no-change\n\nFollow-up body paragraph", "Docs-Reviewed: no-change") {
		t.Fatal("expected mid-body Docs-Reviewed line followed by prose paragraph to be rejected")
	}
	if hasTrailerLine("feat: x\n\nWe mention:\nDocs-Reviewed: no-change\nin prose", "Docs-Reviewed: no-change") {
		t.Fatal("expected Docs-Reviewed embedded in non-trailer prose paragraph to be rejected")
	}
	if !hasTrailerLine("feat: x\n\nDocs-Reviewed: no-change\n", "Docs-Reviewed: no-change") {
		t.Fatal("expected standalone trailing trailer paragraph to be accepted")
	}
	if !hasTrailerLine("feat: x\n\nSigned-off-by: Alice <a@example.com>\nDocs-Reviewed: no-change\n", "Docs-Reviewed: no-change") {
		t.Fatal("expected multi-trailer trailing paragraph to be accepted")
	}
}
