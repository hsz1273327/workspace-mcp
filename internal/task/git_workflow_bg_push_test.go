package task

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

func TestGitWorkflowBackgroundPushSuccessAndSecretRedaction(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	secret := "ghp_bg_git_push_secret_9876543210"
	t.Setenv("TEST_BG_GIT_PUSH_TOKEN", secret)
	creds, err := NewControlCredentials(config.CredentialsConfig{
		GitHub: config.GitHubCredentialsConfig{TokenEnv: "TEST_BG_GIT_PUSH_TOKEN"},
	})
	if err != nil {
		t.Fatalf("NewControlCredentials: %v", err)
	}
	defer creds.Close()
	mgr.SetCredentials(creds)

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	script := "#!/bin/sh\necho \"ARGS:$*\"\necho \"LEAK:" + secret + "\"\nexit 0\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	pushRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:      "push",
		Project:     proj,
		WorkDir:     proj,
		SetUpstream: true,
		Tags:        true,
		Branch:      "feature/assets",
		Background:  true,
	})
	if err != nil {
		t.Fatalf("background push failed: %v", err)
	}
	if !pushRes.Background || !strings.HasPrefix(pushRes.TaskID, "git-") || pushRes.Status != string(BGStatusRunning) || pushRes.ExitCode != -1 || pushRes.RuntimeMode != runtime.ModeDirect {
		t.Fatalf("unexpected background push result: %+v", pushRes)
	}

	waitPush, err := mgr.WaitBG(context.Background(), pushRes.TaskID, 0, 32768, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(push) failed: %v", err)
	}
	if waitPush.Task.Status != BGStatusCompleted || waitPush.Task.ExitCode != 0 || waitPush.Task.Kind != BGTaskKindGit {
		t.Fatalf("unexpected completed push task: %+v", waitPush.Task)
	}
	if !strings.Contains(waitPush.Output, "core.hooksPath=/dev/null") {
		t.Fatalf("expected SafeGitArgs in push output, got: %s", waitPush.Output)
	}
	if !strings.Contains(waitPush.Output, "push -u --tags origin feature/assets") {
		t.Fatalf("expected typed push args in output, got: %s", waitPush.Output)
	}
	if strings.Contains(waitPush.Output, secret) || !strings.Contains(waitPush.Output, "[REDACTED]") {
		t.Fatalf("expected secret token to be redacted in background push log, got: %s", waitPush.Output)
	}
	persistedLog, err := os.ReadFile(waitPush.Task.LogPath)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", waitPush.Task.LogPath, err)
	}
	if strings.Contains(string(persistedLog), secret) || !strings.Contains(string(persistedLog), "[REDACTED]") {
		t.Fatalf("expected secret token to be redacted in persisted log file %s, got: %s", waitPush.Task.LogPath, string(persistedLog))
	}

	release, lockErr := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if lockErr != nil {
		t.Fatalf("expected write lock to be released after completed background push, got: %v", lockErr)
	}
	release()
}

func TestGitWorkflowBackgroundPushRejectsUnsafeArgsAndSpoofedRemote(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://github.com/other/evil.git")

	cases := []struct {
		name string
		req  GitWorkflowRequest
		want string
	}{
		{
			name: "force_flag",
			req: GitWorkflowRequest{
				Action:     "push",
				Project:    proj,
				WorkDir:    proj,
				Force:      true,
				Background: true,
			},
			want: "--force is permanently unsupported",
		},
		{
			name: "plus_branch_refspec",
			req: GitWorkflowRequest{
				Action:     "push",
				Project:    proj,
				WorkDir:    proj,
				Branch:     "+main",
				Background: true,
			},
			want: "cannot start with '-' or '+'",
		},
		{
			name: "dash_option_injection",
			req: GitWorkflowRequest{
				Action:     "push",
				Project:    proj,
				WorkDir:    proj,
				Branch:     "--force-with-lease",
				Background: true,
			},
			want: "cannot start with '-' or '+'",
		},
		{
			name: "spoofed_origin_remote",
			req: GitWorkflowRequest{
				Action:     "push",
				Project:    proj,
				WorkDir:    proj,
				Branch:     "main",
				Background: true,
			},
			want: "outside project",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mgr.RunGitWorkflow(context.Background(), tc.req)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("case %s: expected error containing %q, got: %v", tc.name, tc.want, err)
			}
			release, lockErr := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
			if lockErr != nil {
				t.Fatalf("case %s: expected write lock released after rejected push, got: %v", tc.name, lockErr)
			}
			release()
		})
	}
}

func TestGitWorkflowBackgroundPushWriteLockExclusionAndFailureRelease(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))
	setupGitRepoWithOrigin(t, repoDir, "https://"+proj+".git")

	markerDir := t.TempDir()
	startedFile := filepath.Join(markerDir, "started")
	releaseFile := filepath.Join(markerDir, "release")

	fakeBin := t.TempDir()
	fakeGit := filepath.Join(fakeBin, "git")
	script := "#!/bin/sh\n" +
		"touch \"" + startedFile + "\"\n" +
		"i=0\n" +
		"while [ ! -f \"" + releaseFile + "\" ] && [ $i -lt 100 ]; do\n" +
		"  sleep 0.05\n" +
		"  i=$((i + 1))\n" +
		"done\n" +
		"echo \"push failed: remote rejected\"\n" +
		"exit 1\n"
	if err := os.WriteFile(fakeGit, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	pushRes, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "push",
		Project:    proj,
		WorkDir:    proj,
		Branch:     "main",
		Background: true,
	})
	if err != nil {
		t.Fatalf("background push failed to start: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, statErr := os.Stat(startedFile); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for fake git push to start")
		}
		time.Sleep(20 * time.Millisecond)
	}

	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:     "push",
		Project:    proj,
		WorkDir:    proj,
		Branch:     "main",
		Background: true,
	}); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected concurrent background push to fail fast, got: %v", err)
	}

	if _, err := mgr.RunGitWorkflow(context.Background(), GitWorkflowRequest{
		Action:  "add",
		Project: proj,
		WorkDir: proj,
		All:     true,
	}); err == nil || !strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("expected concurrent sync git write to fail fast during background push, got: %v", err)
	}

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "background git operation") {
		t.Fatalf("expected RunBash to fail fast during background push, got: %v", err)
	}

	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitRes, err := mgr.WaitBG(context.Background(), pushRes.TaskID, 0, 32768, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(push) failed: %v", err)
	}
	if waitRes.Task.Status != BGStatusFailed || waitRes.Task.ExitCode != 1 {
		t.Fatalf("expected failed push task with exit 1, got: %+v", waitRes.Task)
	}
	if !strings.Contains(waitRes.Output, "push failed: remote rejected") {
		t.Fatalf("expected push failure output, got: %s", waitRes.Output)
	}

	release, lockErr := mgr.acquireSyncGitWriteLock(context.Background(), repoDir, proj, true)
	if lockErr != nil {
		t.Fatalf("expected write lock to be released after failed background push, got: %v", lockErr)
	}
	release()
}
