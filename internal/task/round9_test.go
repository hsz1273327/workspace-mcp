package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluateForgePRGate_TeaShortRepoAndCrossHostFlags(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	mgr.controlPolicy.forgeWorkflow.PRGateEnabled = true
	repoRoot := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	if err := mgr.evaluateForgePRGate(context.Background(), repoRoot, repoRoot, proj, "tea", []string{
		"-r", "other/repo", "pulls", "create", "--title", "Closes #1",
	}, os.Environ()); err == nil || !strings.Contains(err.Error(), "cross-repository") {
		t.Fatalf("expected tea -r cross-repository block, got %v", err)
	}

	if err := mgr.evaluateForgePRGate(context.Background(), repoRoot, repoRoot, proj, "gh", []string{
		"--hostname", "evil.example.com", "pr", "create", "--title", "Closes #1",
	}, os.Environ()); err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("expected gh --hostname cross-host block, got %v", err)
	}

	if err := mgr.evaluateForgePRGate(context.Background(), repoRoot, repoRoot, proj, "gh", []string{
		"-H", "evil.example.com", "pr", "create", "--title", "Closes #1",
	}, os.Environ()); err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("expected gh global -H cross-host block, got %v", err)
	}

	if err := mgr.evaluateForgePRGate(context.Background(), repoRoot, repoRoot, proj, "tea", []string{
		"-l", "other-gitea", "pulls", "create", "--title", "Closes #1",
	}, os.Environ()); err == nil || !strings.Contains(err.Error(), "cross-host") {
		t.Fatalf("expected tea -l cross-host block, got %v", err)
	}
}

func TestCommitHasPathspecFromFileFlag_AbbreviatedForms(t *testing.T) {
	for _, args := range [][]string{
		{"-m", "msg", "--pathspec-from=paths.txt"},
		{"-m", "msg", "--pathspec-from", "paths.txt"},
		{"-m", "msg", "--pathspec-file"},
		{"-m", "msg", "--pathspec-file-nul"},
		{"-m", "msg", "--path=paths.txt"},
	} {
		if !commitHasPathspecFromFileFlag(args) {
			t.Errorf("expected commitHasPathspecFromFileFlag(%v) = true", args)
		}
	}
	for _, okArgs := range [][]string{
		{"-m", "msg", "--patch"},
		{"-m", "msg", "--porcelain"},
		{"-m", "msg", "--", "--pathspec-from-file"},
	} {
		if commitHasPathspecFromFileFlag(okArgs) {
			t.Errorf("expected commitHasPathspecFromFileFlag(%v) = false", okArgs)
		}
	}
}
