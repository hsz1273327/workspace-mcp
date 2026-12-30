package workflow

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestDesignGuardrailWorkflowYAML(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "design-guardrail.yml"))
	if err != nil {
		t.Fatalf("read design-guardrail.yml: %v", err)
	}

	var wf struct {
		Name        string            `yaml:"name"`
		Permissions map[string]string `yaml:"permissions"`
		On          struct {
			Push struct {
				Branches []string `yaml:"branches"`
			} `yaml:"push"`
			PullRequest struct {
				Branches []string `yaml:"branches"`
			} `yaml:"pull_request"`
		} `yaml:"on"`
		Jobs map[string]struct {
			If    string `yaml:"if"`
			Steps []struct {
				Name string `yaml:"name"`
				Uses string `yaml:"uses"`
				Run  string `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatalf("parse design-guardrail.yml: %v", err)
	}

	if wf.Name == "" {
		t.Fatal("workflow name must not be empty")
	}
	if wf.Permissions["contents"] != "read" || len(wf.Permissions) != 1 {
		t.Fatalf("expected minimal permissions {contents: read}, got %v", wf.Permissions)
	}
	hasDesignPush := false
	for _, b := range wf.On.Push.Branches {
		if b == "design/**" {
			hasDesignPush = true
		}
	}
	if !hasDesignPush {
		t.Fatalf("expected push.branches to include design/**, got %v", wf.On.Push.Branches)
	}
	if len(wf.On.PullRequest.Branches) == 0 {
		t.Fatal("expected pull_request.branches to be configured")
	}

	job, ok := wf.Jobs["design-guardrail"]
	if !ok {
		t.Fatalf("expected job 'design-guardrail', got %v", wf.Jobs)
	}
	if !strings.Contains(job.If, "startsWith(github.head_ref, 'design/')") {
		t.Fatalf("expected pull_request design/ filter in job.if, got %q", job.If)
	}

	pinnedActionRe := regexp.MustCompile(`^[^@]+@[0-9a-f]{40}$`)
	sawScript := false
	for _, step := range job.Steps {
		if step.Uses != "" && !pinnedActionRe.MatchString(step.Uses) {
			t.Errorf("step %q action %q must be pinned to a full 40-char commit SHA", step.Name, step.Uses)
		}
		if strings.Contains(step.Run, "${{") {
			t.Errorf("step %q run block must not directly interpolate GitHub expressions: %s", step.Name, step.Run)
		}
		if strings.Contains(step.Run, "scripts/check-design-branch.sh") {
			sawScript = true
		}
	}
	if !sawScript {
		t.Fatal("expected workflow to invoke scripts/check-design-branch.sh")
	}
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func writeRepoFile(t *testing.T, dir, rel string, data []byte) {
	t.Helper()
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestCheckDesignBranchScript(t *testing.T) {
	scriptPath, err := filepath.Abs(filepath.Join("..", "..", "scripts", "check-design-branch.sh"))
	if err != nil {
		t.Fatalf("abs script path: %v", err)
	}

	setupRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		runGit(t, dir, "init", "-b", "master")
		writeRepoFile(t, dir, "README.md", []byte("# repo\n"))
		writeRepoFile(t, dir, "docs/design/retired.md", []byte("old\n"))
		writeRepoFile(t, dir, "internal/app.go", []byte("package internal\n"))
		runGit(t, dir, "add", "-A")
		runGit(t, dir, "commit", "-m", "init")
		runGit(t, dir, "checkout", "-b", "design/v0.7.0-test")
		return dir
	}

	runScript := func(dir, baseRef string) (string, error) {
		cmd := exec.Command("bash", scriptPath, baseRef)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	t.Run("allows docs and root README without warning at exact 25 KiB boundary", func(t *testing.T) {
		dir := setupRepo(t)
		writeRepoFile(t, dir, "docs/design/exact.md", make([]byte, 25600))
		writeRepoFile(t, dir, "README.md", []byte("# updated\n"))
		writeRepoFile(t, dir, "README.zh-CN.md", []byte("# 中文\n"))
		writeRepoFile(t, dir, "docs/architecture.md", []byte("# arch\n"))
		runGit(t, dir, "add", "-A")
		runGit(t, dir, "commit", "-m", "docs only")

		out, err := runScript(dir, "master")
		if err != nil {
			t.Fatalf("expected pass, got err=%v\n%s", err, out)
		}
		if strings.Contains(out, "::warning") {
			t.Fatalf("expected no warning at exact 25600 bytes, got:\n%s", out)
		}
	})

	t.Run("emits non-blocking warning when design doc exceeds 25 KiB including spaces in filename", func(t *testing.T) {
		dir := setupRepo(t)
		writeRepoFile(t, dir, "docs/design/my spec.md", make([]byte, 25601))
		runGit(t, dir, "add", "-A")
		runGit(t, dir, "commit", "-m", "large design doc")

		out, err := runScript(dir, "master")
		if err != nil {
			t.Fatalf("expected non-blocking warning (exit 0), got err=%v\n%s", err, out)
		}
		if !strings.Contains(out, "::warning file=docs/design/my spec.md::") {
			t.Fatalf("expected GitHub Actions warning annotation, got:\n%s", out)
		}
	})

	t.Run("handles deleted design doc cleanly", func(t *testing.T) {
		dir := setupRepo(t)
		if err := os.Remove(filepath.Join(dir, "docs", "design", "retired.md")); err != nil {
			t.Fatalf("remove retired.md: %v", err)
		}
		runGit(t, dir, "add", "-A")
		runGit(t, dir, "commit", "-m", "delete retired design doc")

		out, err := runScript(dir, "master")
		if err != nil {
			t.Fatalf("expected pass on deleted design doc, got err=%v\n%s", err, out)
		}
	})

	disallowed := []string{
		"internal/app.go",
		"cmd/main.go",
		"go.mod",
		".github/workflows/design-guardrail.yml",
		"scripts/check-design-branch.sh",
		"README.txt",
		"sub/README.md",
	}
	for _, badPath := range disallowed {
		t.Run("blocks disallowed path "+badPath, func(t *testing.T) {
			dir := setupRepo(t)
			writeRepoFile(t, dir, badPath, []byte("modified\n"))
			runGit(t, dir, "add", "-A")
			runGit(t, dir, "commit", "-m", "bad edit")

			out, err := runScript(dir, "master")
			if err == nil {
				t.Fatalf("expected failure for disallowed path %q, got exit 0:\n%s", badPath, out)
			}
			if !strings.Contains(out, "::error file="+badPath+"::") {
				t.Fatalf("expected ::error annotation for %q, got:\n%s", badPath, out)
			}
		})
	}

	t.Run("fails closed when base ref is missing", func(t *testing.T) {
		dir := setupRepo(t)
		out, err := runScript(dir, "origin/does-not-exist")
		if err == nil {
			t.Fatalf("expected fail-closed error for missing base ref, got exit 0:\n%s", out)
		}
		if !strings.Contains(out, "::error::Unable to resolve base commit") {
			t.Fatalf("expected base ref error message, got:\n%s", out)
		}
	})
}
