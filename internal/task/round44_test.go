//go:build unix

package task

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestLoadRepoIssueTemplateSecurity(t *testing.T) {
	repo := t.TempDir()
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	gitCfg := filepath.Join(gitDir, "config")
	if err := os.WriteFile(gitCfg, []byte("[core]\n\tsecret = topsecret\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Valid regular template file works.
	tplDir := filepath.Join(repo, ".workspace-mcp", "templates")
	if err := os.MkdirAll(tplDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tplPath := filepath.Join(tplDir, "issue.md")
	if err := os.WriteFile(tplPath, []byte("TEMPLATE {{BACKGROUND}}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ""); got != "TEMPLATE {{BACKGROUND}}" {
		t.Fatalf("expected valid template content, got %q", got)
	}

	// 2. Direct .git templateDir rejected.
	if err := os.WriteFile(filepath.Join(gitDir, "issue.md"), []byte("LEAK"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ".git"); got != "" {
		t.Fatalf("expected .git templateDir rejected, got %q", got)
	}

	// 3. Symlink leaf pointing to .git/config rejected.
	if err := os.Remove(tplPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../.git/config", tplPath); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ""); got != "" {
		t.Fatalf("expected symlink issue.md -> .git/config rejected, got %q", got)
	}

	// 4. Symlink parent directory rejected.
	linkDir := filepath.Join(repo, "linktpl")
	if err := os.Symlink(".git", linkDir); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, "linktpl"); got != "" {
		t.Fatalf("expected symlink parent dir rejected, got %q", got)
	}

	// 5. Hardlink to .git/config rejected.
	if err := os.Remove(tplPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(gitCfg, tplPath); err != nil {
		t.Fatal(err)
	}
	if got := loadRepoIssueTemplate(repo, ""); got != "" {
		t.Fatalf("expected hardlink to .git/config rejected, got %q", got)
	}

	// 6. FIFO at issue.md rejected without blocking.
	if err := os.Remove(tplPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(tplPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan string, 1)
	go func() {
		done <- loadRepoIssueTemplate(repo, "")
	}()
	select {
	case got := <-done:
		if got != "" {
			t.Fatalf("expected FIFO issue.md rejected, got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("loadRepoIssueTemplate blocked on FIFO")
	}
}

func TestKillBG_KillsLingeringSamePGIDChildAfterLeaderExit(t *testing.T) {
	wsRoot := t.TempDir()
	repoRoot := filepath.Join(wsRoot, "github.com", "org", "repo")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(wsRoot, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{
		MaxBGTasks: 8,
	})
	defer mgr.Shutdown()

	pidFile := filepath.Join(repoRoot, "lingering.pid")
	var reapedCount atomic.Int32
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "bgkill",
		Project:      "github.com/org/repo",
		RepoRoot:     repoRoot,
		WorkDir:      repoRoot,
		CommandLabel: "leader-exit-lingering-child",
		Timeout:      10 * time.Second,
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			// Child keeps stdout open so cmd.Wait() waits in WaitDelay after leader exits 0.
			cmd := exec.CommandContext(ctx, "sh", "-c",
				`sh -c 'echo $$ > "$1"; sleep 30' _ "$1" & while [ ! -s "$1" ]; do sleep 0.01; done; exit 0`,
				"_", pidFile)
			cmd.Dir = repoRoot
			procutil.ConfigureManagedProcessGroup(cmd)
			return cmd, nil, nil
		},
		OnReaped: func() {
			reapedCount.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}

	// Wait for pidFile to be written and leader to exit while child still holds stdout open.
	deadline := time.Now().Add(2 * time.Second)
	var childPID int
	for time.Now().Before(deadline) {
		if raw, readErr := os.ReadFile(pidFile); readErr == nil && len(strings.TrimSpace(string(raw))) > 0 {
			if p, convErr := strconv.Atoi(strings.TrimSpace(string(raw))); convErr == nil && p > 1 {
				childPID = p
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if childPID <= 1 {
		t.Fatalf("timed out waiting for lingering child pid file")
	}
	t.Cleanup(func() { _ = syscall.Kill(childPID, syscall.SIGKILL) })
	time.Sleep(50 * time.Millisecond)

	if _, err := mgr.KillBGAuthorized(info.ID, nil); err != nil {
		t.Fatalf("KillBGAuthorized: %v", err)
	}
	if got := reapedCount.Load(); got != 1 {
		t.Fatalf("expected OnReaped to run exactly once after Wait, got %d", got)
	}

	killDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(killDeadline) {
		if killErr := syscall.Kill(childPID, 0); errors.Is(killErr, syscall.ESRCH) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("lingering same-PGID child %d survived KillBGAuthorized after leader exit", childPID)
}

func TestAbortUnregisteredBGTaskFiresOnReapedBeforeOnComplete(t *testing.T) {
	cmd := exec.Command("sh", "-c", "sleep 30")
	procutil.ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	var order []string
	bt := &bgTask{
		cmd: cmd,
		onReaped: func() {
			order = append(order, "reaped")
		},
		onComplete: func(status BGStatus) {
			order = append(order, "complete:"+string(status))
		},
	}
	abortUnregisteredBGTask(bt)
	if len(order) != 2 || order[0] != "reaped" || order[1] != "complete:killed" {
		t.Fatalf("abortUnregisteredBGTask callback order = %v, want [reaped complete:killed]", order)
	}
}

func TestCommitOptionalShortOptionClusterAndCommentCharStripping(t *testing.T) {
	// -SF attaches 'F' as -S keyid; it must NOT consume the next arg (--pathspec-from-file=x).
	if commitOptionConsumesNextArg("-SF") {
		t.Fatalf("expected commitOptionConsumesNextArg(-SF) to be false")
	}
	if !commitHasPathspecFromFileFlag([]string{"-SF", "--pathspec-from-file=x", "-m", "msg"}) {
		t.Fatalf("expected -SF --pathspec-from-file=x to be detected")
	}
	if commitHasPathspecFromFileFlag([]string{"-m", "--pathspec-from"}) {
		t.Fatalf("expected -m --pathspec-from message value not to be flagged")
	}
	// Non-default comment char scissors and comment lines must be stripped.
	msg := "feat: change\n; ------------------------ >8 ------------------------\nDocs-Reviewed: no-change"
	if got := stripGitScissorsTail(msg); strings.Contains(got, "Docs-Reviewed") {
		t.Fatalf("stripGitScissorsTail with ';' commentChar leaked trailer: %q", got)
	}
	commented := "feat: change\n; Docs-Reviewed: no-change\n"
	if got := stripGitCommentLines(commented, ";"); strings.Contains(got, "Docs-Reviewed") {
		t.Fatalf("stripGitCommentLines(';') leaked trailer: %q", got)
	}
}

func TestCommitAbbreviatedLongOptionsCannotBypassPolicy(t *testing.T) {
	// --mess expands to --message and consumes --dry-run as its value, so isGitCommitCommand must stay true.
	isCommit, _ := isGitCommitCommand([]string{"commit", "--mess", "--dry-run"})
	if !isCommit {
		t.Fatalf("expected `git commit --mess --dry-run` to remain recognized as a commit")
	}
	// --cle=scissors expands to --cleanup=scissors and must strip the scissors tail.
	got, err := extractCommitMessage(context.Background(), nil, "", "", nil, []string{
		"--cle=scissors",
		"--mess=feat: test\n# ------------------------ >8 ------------------------\nDocs-Reviewed: no-change",
	})
	if err != nil {
		t.Fatalf("extractCommitMessage: %v", err)
	}
	if strings.Contains(got, "Docs-Reviewed") {
		t.Fatalf("expected --cle=scissors to strip trailer after scissors cut, got %q", got)
	}
}

func TestWatchBGTaskUnpinnedEarlyReapedFallbackKillsOnTimeoutAndKillBG(t *testing.T) {
	origPin := pinProcessGroupFn
	origWait := waitBeforeReapFn
	pinProcessGroupFn = func(*exec.Cmd) *procutil.ProcessGroupPin { return nil }
	waitBeforeReapFn = func(*exec.Cmd) bool { return false }
	t.Cleanup(func() {
		pinProcessGroupFn = origPin
		waitBeforeReapFn = origWait
	})

	mgr := &Manager{}

	t.Run("timeout", func(t *testing.T) {
		taskCtx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		cmd := exec.Command("sleep", "30")
		procutil.ConfigureManagedProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		bt := &bgTask{
			info:   BGTaskInfo{ID: "bg-r16-timeout", Status: BGStatusRunning, RuntimeMode: runtime.ModeDirect},
			cmd:    cmd,
			buf:    newLockedBuffer(4096, nil),
			cancel: cancel,
			doneCh: make(chan struct{}),
		}
		done := make(chan struct{})
		go func() {
			mgr.watchBGTask(taskCtx, bt)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("watchBGTask hung on timeout when unpinned and WaitBeforeReap is unavailable")
		}
		if bt.snapshot().Status != BGStatusTimedOut {
			t.Fatalf("status = %s, want %s", bt.snapshot().Status, BGStatusTimedOut)
		}
	})

	t.Run("kill", func(t *testing.T) {
		taskCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cmd := exec.Command("sleep", "30")
		procutil.ConfigureManagedProcessGroup(cmd)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start: %v", err)
		}
		bt := &bgTask{
			info:   BGTaskInfo{ID: "bg-r16-kill", Status: BGStatusRunning, RuntimeMode: runtime.ModeDirect},
			cmd:    cmd,
			buf:    newLockedBuffer(4096, nil),
			cancel: cancel,
			doneCh: make(chan struct{}),
		}
		done := make(chan struct{})
		go func() {
			mgr.watchBGTask(taskCtx, bt)
			close(done)
		}()
		time.Sleep(80 * time.Millisecond)
		mgr.signalKillBGTask(bt)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			t.Fatal("watchBGTask hung on signalKillBGTask when unpinned and WaitBeforeReap is unavailable")
		}
		if bt.snapshot().Status != BGStatusKilled {
			t.Fatalf("status = %s, want %s", bt.snapshot().Status, BGStatusKilled)
		}
	})
}

func TestCommitPathspecIgnoresRepoDiffRelativeTrue(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "main.go"), []byte("package sub\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "sub/main.go")
	runGit("commit", "-m", "init sub")
	runGit("config", "diff.relative", "true")
	if err := os.WriteFile(filepath.Join(subDir, "main.go"), []byte("package sub\n// changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	policy := GitCommitPolicy{
		Enabled:            true,
		PublicSurfaceGlobs: []string{"sub/**"},
		DocGlobs:           []string{"README.md", "docs/**"},
	}
	err := evaluateGitCommitPolicyStatic(
		context.Background(),
		repo,
		subDir,
		"github.com/org/repo",
		[]string{"commit", "-m", "feat: update sub", "--", "main.go"},
		os.Environ(),
		policy,
	)
	if err == nil || !strings.Contains(err.Error(), "sub/main.go") {
		t.Fatalf("expected public-surface gate to catch sub/main.go despite diff.relative=true, got: %v", err)
	}
}

func TestExtractCommitMessageUnreadableSourceCannotFallBackToTemplate(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	repo := t.TempDir()
	outsideDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main.go")
	runGit("commit", "-m", "init without trailer")

	tplPath := filepath.Join(repo, "tpl.txt")
	if err := os.WriteFile(tplPath, []byte("feat: from template\n\nDocs-Reviewed: no-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tplPath, filepath.Join(repo, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "big.txt"), make([]byte, maxCommitMsgFileBytes+16), 0o644); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideDir, "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("feat: outside\n\nDocs-Reviewed: no-change\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n// v2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "main.go")

	policy := GitCommitPolicy{
		Enabled:            true,
		PublicSurfaceGlobs: []string{"main.go"},
		DocGlobs:           []string{"README.md"},
	}

	cases := []struct {
		name string
		args []string
	}{
		{name: "symlink -F with -t", args: []string{"commit", "-F", "link.txt", "-t", "tpl.txt"}},
		{name: "outside -F with -t", args: []string{"commit", "-F", outsideFile, "-t", "tpl.txt"}},
		{name: "oversized -F with -t", args: []string{"commit", "-F", "big.txt", "-t", "tpl.txt"}},
		{name: "stdin -F - with -t", args: []string{"commit", "-F", "-", "-t", "tpl.txt"}},
		{name: "empty -F with -t", args: []string{"commit", "-F", "empty.txt", "-t", "tpl.txt"}},
		{name: "amend --no-edit with -t", args: []string{"commit", "--amend", "--no-edit", "-t", "tpl.txt"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := evaluateGitCommitPolicyStatic(
				context.Background(), repo, repo, "github.com/org/repo",
				tc.args, os.Environ(), policy,
			)
			if err == nil {
				t.Fatalf("expected commit policy to reject %s, got nil", tc.name)
			}
		})
	}

	brokenEnv := append(os.Environ(), "GIT_WORK_TREE="+filepath.Join(outsideDir, "missing-worktree"))
	err := evaluateGitCommitPolicyStatic(
		context.Background(), repo, repo, "github.com/org/repo",
		[]string{"commit", "-a", "-m", "feat: update\n\nDocs-Reviewed: no-change"},
		brokenEnv, policy,
	)
	if err == nil {
		t.Fatalf("expected `git commit -a` to fail closed when git diff --name-only fails")
	}
}

func TestCheckTopRelativeMarkdownLinksRejectsAbsoluteAndStripsQuery(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, "docs"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "README.md"), []byte("# nested\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "docs", "guide.md"), []byte("[abs](/README.md) [q](README.md?plain=1#top)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	root, err := security.OpenSafeRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	broken, err := checkTopRelativeMarkdownLinks(&rootDocSource{root: root}, "docs/guide.md")
	if err != nil {
		t.Fatalf("checkTopRelativeMarkdownLinks: %v", err)
	}
	if len(broken) != 1 || broken[0] != "/README.md" {
		t.Fatalf("expected only /README.md to be flagged broken, got %v", broken)
	}
}

func TestAbortUnregisteredBGTaskKillsEscapedPGIDWithoutHanging(t *testing.T) {
	// Child intentionally started without Setpgid so strict kill(-pid) fails ESRCH
	// and abortUnregisteredBGTask must fall back to cmd.Process.Kill().
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	bt := &bgTask{cmd: cmd}
	start := time.Now()
	abortUnregisteredBGTask(bt)
	if time.Since(start) > 3*time.Second {
		t.Fatalf("abortUnregisteredBGTask took %v, expected prompt fallback kill", time.Since(start))
	}
}

func TestStripGitScissorsTailPreservesOrdinaryBodyWithArrowsAndDashes(t *testing.T) {
	body := "fix: handle >8 items ---- see issue #12\n\nDocs-Reviewed: no-change\n"
	if got := stripGitScissorsTail(body); got != body {
		t.Fatalf("ordinary body was erroneously truncated:\ngot:  %q\nwant: %q", got, body)
	}
	withScissors := "fix: summary\n# ------------------------ >8 ------------------------\nDocs-Reviewed: no-change\n"
	if got := stripGitScissorsTail(withScissors); got != "fix: summary" {
		t.Fatalf("actual scissors tail was not stripped: %q", got)
	}
}
