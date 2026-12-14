package task

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/notify"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func newTestManager(t *testing.T, maxBG int) (*Manager, string) {
	t.Helper()
	root := t.TempDir()
	proj := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	logDir := t.TempDir()

	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(logDir, 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         maxBG,
		MaxRetainedBGTasks: 2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		TaskLogRetention:   time.Hour,
	})
	return mgr, "github.com/org/demo"
}

func TestLockedBufferBoundedWindow(t *testing.T) {
	buf := newLockedBuffer(10, nil)
	if _, err := buf.Write([]byte("0123456789")); err != nil {
		t.Fatal(err)
	}
	if _, err := buf.Write([]byte("abcdefghij12345")); err != nil {
		t.Fatal(err)
	}

	chunk, next, truncated := buf.Slice(0, 100)
	if !truncated {
		t.Fatal("expected truncated=true when offset precedes sliding window")
	}
	if string(chunk) != "fghij12345" || next != 25 {
		t.Fatalf("unexpected slice result: chunk=%q next=%d", string(chunk), next)
	}

	chunk2, next2, truncated2 := buf.Slice(20, 3)
	if !truncated2 || string(chunk2) != "123" || next2 != 23 {
		t.Fatalf("unexpected sub-slice result: chunk=%q next=%d truncated=%v", string(chunk2), next2, truncated2)
	}
}

func TestRunBashSuccessAndEnvRedaction(t *testing.T) {
	t.Setenv("WORKSPACE_TEST_SECRET", "super-secret-value")
	mgr, proj := newTestManager(t, 4)

	if _, err := mgr.RunBash(context.Background(), "", ".", `echo "nope"`, 2*time.Second); err == nil {
		t.Fatal("expected RunBash to fail when work_dir is not inside a <host>/<owner>/<repo> repo")
	}
	if _, err := mgr.RunBash(context.Background(), proj, ".", `echo "nope"`, 2*time.Second); err == nil {
		t.Fatal("expected RunBash with explicit project to still reject non-repo work_dir")
	}
	if _, err := mgr.RunBash(context.Background(), "github.com/org/other", proj, `echo "nope"`, 2*time.Second); err == nil {
		t.Fatal("expected RunBash to reject explicit project mismatching work_dir")
	}
	if _, err := mgr.StartBG("", ".", `echo "nope"`, 2*time.Second); err == nil {
		t.Fatal("expected StartBG to fail when work_dir is not inside a <host>/<owner>/<repo> repo")
	}
	if _, err := mgr.StartBG(proj, ".", `echo "nope"`, 2*time.Second); err == nil {
		t.Fatal("expected StartBG with explicit project to still reject non-repo work_dir")
	}
	if _, err := mgr.StartBG("github.com/org/other", proj, `echo "nope"`, 2*time.Second); err == nil {
		t.Fatal("expected StartBG to reject explicit project mismatching work_dir")
	}

	res, err := mgr.RunBash(context.Background(), "", proj, `echo "hello:$WORKSPACE_TEST_SECRET"`, 5*time.Second)
	if err != nil {
		t.Fatalf("RunBash failed: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("expected exit 0, got %d (output=%q)", res.ExitCode, res.Output)
	}
	if strings.Contains(res.Output, "super-secret-value") {
		t.Fatalf("expected sensitive env var to be redacted, got %q", res.Output)
	}
	if strings.TrimSpace(res.Output) != "hello:" {
		t.Errorf("unexpected output: %q", res.Output)
	}
}

func TestRunBashMissingCommandNotifiesInbox(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	mn := &mockNotifier{ch: make(chan notify.TaskCompletionEvent, 1)}
	mgr.SetNotifier(mn)

	res, err := mgr.RunBash(context.Background(), proj, proj, `nonexistent_cli_tool_xyz_123 --version`, 5*time.Second)
	if err != nil {
		t.Fatalf("RunBash returned unexpected error: %v", err)
	}
	if res.ExitCode != 127 {
		t.Fatalf("expected exit code 127 for missing CLI, got %d", res.ExitCode)
	}

	select {
	case ev := <-mn.ch:
		if ev.ExitCode != 127 || ev.Status != string(BGStatusFailed) || ev.Project != proj {
			t.Fatalf("unexpected missing-tool notification event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for missing-tool email notification")
	}
}

func TestForbiddenForgeCLIsBlockedInRunBashAndStartBG(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	blocked := []string{
		`gh issue list`,
		`tea pr list`,
		`/usr/bin/gh auth status`,
		`/usr/local/bin/tea login list`,
		`cd sub && PAGER=cat gh pr view 22 | head -n 10`,
		`if true; then tea issues; fi`,
		`echo "$(gh auth token)"`,
		"echo `tea milestones`",
		`"gh" status`,
		`$'gh' status`,
		`$'tea' issues`,
		`$"gh" auth status`,
		`command -p gh --version`,
		`sudo -u root gh issue list`,
		`env -u FOO tea pr list`,
		`2>&1 gh --version`,
		`1<&0 tea pr list`,
		`>/dev/null gh issue list`,
		`2> /dev/null tea issues`,
		`&>/dev/null gh status`,
		`$(printf gh) issue list`,
		"`echo tea` pr list",
	}
	for _, script := range blocked {
		if _, err := mgr.RunBash(context.Background(), proj, proj, script, 2*time.Second); err == nil {
			t.Errorf("expected RunBash to block %q", script)
		}
		if _, err := mgr.StartBG(proj, proj, script, 2*time.Second); err == nil {
			t.Errorf("expected StartBG to block %q", script)
		}
	}

	allowed := []string{
		`echo "gh issue list"`,
		`echo 'tea pr list'`,
		`printf "%s\n" high tea_cup`,
		"# gh issue list\necho ok",
		`echo foo >&2`,
		`echo foo 2>&1`,
		`FOO=$(echo bar) echo "$FOO"`,
		`echo "$(echo hi)"`,
	}
	for _, script := range allowed {
		res, err := mgr.RunBash(context.Background(), proj, proj, script, 5*time.Second)
		if err != nil {
			t.Errorf("expected RunBash to allow %q, got err: %v", script, err)
		} else if res.ExitCode != 0 {
			t.Errorf("expected exit 0 for %q, got %d (%q)", script, res.ExitCode, res.Output)
		}
	}
}

func TestRunControlCLIWhitelistAndDirectExecution(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "github.com", "org", "dc-repo")
	if err := os.MkdirAll(filepath.Join(repo, ".devcontainer"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".devcontainer", "devcontainer.json"), []byte(`{}`), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Configure router to force DevContainer mode with a nonexistent CLI; RunControlCLI
	// must still run directly on the control plane without touching DevContainer.
	router := runtime.NewRouter(runtime.ModeDevContainer, nil, "nonexistent-devcontainer-cli")
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
	})
	defer mgr.Shutdown()

	const proj = "github.com/org/dc-repo"

	for _, disallowed := range []string{"bash", "sh", "python3", "/usr/bin/git", "ls", ""} {
		if _, err := mgr.RunControlCLI(context.Background(), proj, proj, disallowed, []string{"--version"}, 5*time.Second); err == nil {
			t.Errorf("expected RunControlCLI to reject disallowed cli %q", disallowed)
		}
	}

	disallowedGitArgs := [][]string{
		{"-C", "/tmp", "status"},
		{"-C/tmp", "status"},
		{"--git-dir=/tmp/.git", "status"},
		{"--git-dir", "/tmp/.git", "status"},
		{"--work-tree=/tmp", "status"},
		{"--work-tree", "/tmp", "status"},
		{"-c", "core.worktree=/tmp", "status"},
		{"-c", "alias.x=!id", "x"},
		{"-calias.x=!id", "x"},
		{"--config-env", "alias.x=EVIL", "x"},
		{"--config-env=alias.x=EVIL", "x"},
		{"--exec-path=/tmp", "pwn"},
		{"--exec-path", "/tmp", "pwn"},
		{"--namespace=foo", "status"},
		{"config", "alias.x", "!id"},
		{"--no-pager", "config", "--list"},
	}
	for _, gitArgs := range disallowedGitArgs {
		if _, err := mgr.RunControlCLI(context.Background(), proj, proj, "git", gitArgs, 5*time.Second); err == nil {
			t.Errorf("expected RunControlCLI to reject disallowed git args %v", gitArgs)
		}
	}

	if _, err := exec.LookPath("git"); err == nil {
		res, err := mgr.RunControlCLI(context.Background(), proj, proj, "git", []string{"--no-pager", "--version"}, 5*time.Second)
		if err != nil {
			t.Fatalf("RunControlCLI(git --no-pager --version) failed: %v", err)
		}
		if res.ExitCode != 0 || res.RuntimeMode != runtime.ModeDirect || !strings.Contains(res.Output, "git version") {
			t.Fatalf("unexpected RunControlCLI result: %+v", res)
		}
	}
}

func TestControlCLIPolicyCustomAllowlistAndMandatoryDenylist(t *testing.T) {
	// Even if a user switches to denylist mode and attempts to allowlist --exec-path or -C,
	// mandatory built-in denylists must still block them, while user extra denials also apply.
	pol := compileControlCLIPolicy(ControlCLIPolicy{
		PolicyMode:                ControlCLIPolicyDenylist,
		AllowedCLIs:               []string{"git"},
		AllowedGitGlobalFlags:     []string{"--exec-path", "-C", "--no-pager"},
		ExtraDeniedGitFlags:       []string{"--literal-pathspecs"},
		ExtraDeniedGitSubcommands: []string{"push"},
	})

	for _, mustBlock := range [][]string{
		{"--exec-path=/tmp", "status"},
		{"-C", "/tmp", "status"},
		{"config", "--list"},
		{"--literal-pathspecs", "status"},
		{"push", "origin", "main"},
		{"diff", "--ext-diff"},
	} {
		if err := pol.validateGitArgs(mustBlock); err == nil {
			t.Errorf("expected policy to block %v", mustBlock)
		}
	}

	if err := pol.validateGitArgs([]string{"--no-pager", "status"}); err != nil {
		t.Errorf("expected policy to allow --no-pager status, got: %v", err)
	}
}

func TestRunBashTimeoutKillsProcessGroup(t *testing.T) {
	mgr, proj := newTestManager(t, 4)

	start := time.Now()
	res, err := mgr.RunBash(context.Background(), proj, proj, `sleep 30 & wait`, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("RunBash returned unexpected error: %v", err)
	}
	elapsed := time.Since(start)
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("expected process group kill to return promptly, took %v", elapsed)
	}
}

func TestBackgroundTaskLifecycleAndKill(t *testing.T) {
	mgr, proj := newTestManager(t, 1)
	defer mgr.Shutdown()

	info, err := mgr.StartBG("", proj, `echo "line1"; sleep 10`, 30*time.Second)
	if err != nil {
		t.Fatalf("StartBG failed: %v", err)
	}
	if info.Status != BGStatusRunning {
		t.Fatalf("expected running status, got %q", info.Status)
	}
	if info.Project != "github.com/org/demo" {
		t.Fatalf("expected auto-derived canonical project ID, got %q", info.Project)
	}

	// Concurrency cap = 1 should reject a second concurrent task
	if _, err := mgr.StartBG(proj, proj, `echo "second"`, 10*time.Second); err == nil {
		t.Fatal("expected concurrency limit error")
	}

	// Poll until line1 appears
	deadline := time.Now().Add(3 * time.Second)
	var collected string
	var offset int64
	for time.Now().Before(deadline) {
		poll, pollErr := mgr.PollBG(info.ID, offset, 1024)
		if pollErr != nil {
			t.Fatalf("PollBG failed: %v", pollErr)
		}
		collected += poll.Output
		offset = poll.NextOffset
		if strings.Contains(collected, "line1") {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(collected, "line1") {
		t.Fatalf("expected line1 in background output, got %q", collected)
	}

	killed, err := mgr.KillBG(info.ID)
	if err != nil {
		t.Fatalf("KillBG failed: %v", err)
	}
	if killed.Status != BGStatusKilled {
		t.Fatalf("expected killed status, got %q", killed.Status)
	}

	all := mgr.ListBG()
	if len(all) != 1 || all[0].ID != info.ID {
		t.Fatalf("unexpected ListBG result: %+v", all)
	}
}

// TestShutdownKillsRunningTasksConcurrently guards against Shutdown serializing KillBG calls.
// KillBG waits up to 3s per task for teardown, so a sequential loop over N tasks could block
// Shutdown for N*3s and blow through the 10s HTTP drain window.
func TestShutdownKillsRunningTasksConcurrently(t *testing.T) {
	mgr, proj := newTestManager(t, 8)

	// Real background tasks that stay alive until Shutdown kills their process group.
	realTasks := make([]*bgTask, 0, 4)
	for i := 0; i < 4; i++ {
		info, err := mgr.StartBG(proj, proj, `sleep 30`, 30*time.Second)
		if err != nil {
			t.Fatalf("StartBG[%d] failed: %v", i, err)
		}
		mgr.mu.Lock()
		bt := mgr.tasks[info.ID]
		mgr.mu.Unlock()
		if bt == nil {
			t.Fatalf("background task %q not tracked", info.ID)
		}
		realTasks = append(realTasks, bt)
	}

	// Simulated tasks whose teardown ignores the kill request and only completes after ~2.8s,
	// close to KillBG's 3s per-task grace window. A sequential Shutdown would need ~11s.
	const slowCount = 4
	slowTasks := make([]*bgTask, 0, slowCount)
	for i := 0; i < slowCount; i++ {
		id := fmt.Sprintf("slow-teardown-%d", i)
		bt := &bgTask{
			info:   BGTaskInfo{ID: id, Project: proj, Status: BGStatusRunning, StartedAt: time.Now()},
			cancel: func() {},
			doneCh: make(chan struct{}),
		}
		go func(bt *bgTask) {
			time.Sleep(2800 * time.Millisecond)
			bt.mu.Lock()
			bt.info.Status = BGStatusKilled
			bt.mu.Unlock()
			close(bt.doneCh)
		}(bt)
		mgr.mu.Lock()
		mgr.tasks[id] = bt
		mgr.mu.Unlock()
		slowTasks = append(slowTasks, bt)
	}

	start := time.Now()
	mgr.Shutdown()
	elapsed := time.Since(start)
	if elapsed >= 5*time.Second {
		t.Fatalf("Shutdown took %v for %d tasks; running tasks must be killed concurrently within 5s", elapsed, len(realTasks)+len(slowTasks))
	}

	for _, bt := range realTasks {
		if snap := bt.snapshot(); snap.Status != BGStatusKilled {
			t.Fatalf("expected background task %q to be killed by Shutdown, got status %q", snap.ID, snap.Status)
		}
	}
	for _, bt := range slowTasks {
		if snap := bt.snapshot(); snap.Status != BGStatusKilled {
			t.Fatalf("expected slow task %q to be killed by Shutdown, got status %q", snap.ID, snap.Status)
		}
	}
}

type mockNotifier struct {
	ch chan notify.TaskCompletionEvent
}

func (m *mockNotifier) NotifyTaskCompleted(_ context.Context, event notify.TaskCompletionEvent) error {
	m.ch <- event
	return nil
}

func TestWaitBGAndCompletionNotification(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	mn := &mockNotifier{ch: make(chan notify.TaskCompletionEvent, 1)}
	mgr.SetNotifier(mn)

	info, err := mgr.StartBG(proj, proj, `echo "notify-done"`, 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG failed: %v", err)
	}

	res, err := mgr.WaitBG(context.Background(), info.ID, 0, 1024, 5*time.Second)
	if err != nil {
		t.Fatalf("WaitBG failed: %v", err)
	}
	if res.Task.Status != BGStatusCompleted || !strings.Contains(res.Output, "notify-done") {
		t.Fatalf("unexpected WaitBG result: %+v", res)
	}

	select {
	case ev := <-mn.ch:
		if ev.TaskID != info.ID || ev.Status != string(BGStatusCompleted) || !strings.Contains(ev.OutputTail, "notify-done") {
			t.Fatalf("unexpected notification event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for completion notification")
	}
}

func TestPruneFinishedAndCleanExpiredLogs(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	for i := 0; i < 4; i++ {
		info, err := mgr.StartBG(proj, proj, `echo "ok"`, 10*time.Second)
		if err != nil {
			t.Fatalf("StartBG %d failed: %v", i, err)
		}
		if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 256, 5*time.Second); err != nil {
			t.Fatalf("WaitBG %d failed: %v", i, err)
		}
	}

	if got := len(mgr.ListBG()); got > 2 {
		t.Fatalf("expected at most 2 retained finished tasks, got %d", got)
	}

	oldLog := filepath.Join(mgr.output.LogDir(), "stale.log")
	if err := os.WriteFile(oldLog, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(oldLog, past, past); err != nil {
		t.Fatal(err)
	}

	removed := mgr.CleanExpiredLogs(time.Now())
	if removed != 1 {
		t.Fatalf("expected 1 expired log removed, got %d", removed)
	}
	if _, err := os.Stat(oldLog); !os.IsNotExist(err) {
		t.Fatalf("expected stale.log to be deleted, stat err=%v", err)
	}
}

func TestControlCLIPolicyAndTruncationHints(t *testing.T) {
	root := t.TempDir()
	projDir := filepath.Join(root, "github.com", "org", "demo")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	output := security.NewOutputProcessor(t.TempDir(), 4096, []string{"SECRET", "TOKEN"})
	mgr := NewManager(guard, router, output, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 2,
		DefaultBGTimeout:   30 * time.Second,
		MaxBGTimeout:       time.Minute,
		TaskLogRetention:   time.Hour,
		ControlCLI:         DefaultControlCLIPolicy(),
	})
	defer mgr.Shutdown()

	proj := "github.com/org/demo"

	_, err = mgr.RunControlCLI(context.Background(), "", proj, "git", []string{"-C", "/tmp", "status"}, 2*time.Second)
	if err == nil {
		t.Fatal("expected -C flag to be blocked")
	}
	if !strings.Contains(err.Error(), "permanently denied in run_control_cli") || !strings.Contains(err.Error(), "work_dir") {
		t.Fatalf("unexpected -C error message: %v", err)
	}

	_, err = mgr.RunControlCLI(context.Background(), "", proj, "git", []string{"--paginate", "status"}, 2*time.Second)
	if err == nil {
		t.Fatal("expected non-allowlisted global flag to be blocked")
	}
	if !strings.Contains(err.Error(), "not permitted by execution.control_cli policy") || !strings.Contains(err.Error(), "execution.control_cli") {
		t.Fatalf("unexpected global flag policy error: %v", err)
	}

	_, err = mgr.PollBG("bg-missing", 0, 1024)
	if err == nil || !strings.Contains(err.Error(), "list_bg") {
		t.Fatalf("expected PollBG missing task error to hint list_bg, got: %v", err)
	}

	inline, truncated, logPath, procErr := mgr.output.Process("task-trunc-hint", []byte(strings.Repeat("x", 10000)))
	if procErr != nil {
		t.Fatalf("Process failed: %v", procErr)
	}
	if !truncated || !strings.Contains(inline, "full log persisted on server") || !strings.Contains(logPath, "task-trunc-hint.log") {
		t.Fatalf("unexpected truncation result: truncated=%v logPath=%q inline=%q", truncated, logPath, inline)
	}
}
func TestCleanExpiredBGTasks(t *testing.T) {
	wsRoot := t.TempDir()
	repoDir := filepath.Join(wsRoot, "github.com", "acme", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	guard, err := security.NewPathGuard(wsRoot, []string{"github.com/acme/demo"})
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(t.TempDir(), 4096, nil)
	router := runtime.NewRouter(runtime.ModeDirect, nil, "")
	mgr := NewManager(guard, router, outProc, Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         4,
		MaxRetainedBGTasks: 10,
		BGTaskRetention:    48 * time.Hour,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	info, err := mgr.StartBG("", "github.com/acme/demo", "echo retained", 5*time.Second)
	if err != nil {
		t.Fatalf("StartBG: %v", err)
	}
	if _, err := mgr.WaitBG(context.Background(), info.ID, 0, 4096, 5*time.Second); err != nil {
		t.Fatalf("WaitBG: %v", err)
	}

	// Within 48h -> retained
	if removed := mgr.CleanExpiredBGTasks(time.Now().Add(47 * time.Hour)); removed != 0 {
		t.Fatalf("expected 0 removed before 48h, got %d", removed)
	}
	if len(mgr.ListBG()) != 1 {
		t.Fatalf("expected task retained before 48h")
	}

	// Past 48h -> pruned
	if removed := mgr.CleanExpiredBGTasks(time.Now().Add(49 * time.Hour)); removed != 1 {
		t.Fatalf("expected 1 removed after 48h, got %d", removed)
	}
	if len(mgr.ListBG()) != 0 {
		t.Fatalf("expected 0 tasks after 48h cleanup")
	}
}

func TestMain(m *testing.M) {
	if security.MaybeRunLandlockHelper() {
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestRunPythonLandlockSandboxDefaultAndOptOut(t *testing.T) {
	if security.LandlockABIVersion() < 1 {
		t.Skip("Linux Landlock LSM unavailable on this host")
	}

	mgr, proj := newTestManager(t, 4)
	outsideFile := filepath.Join(t.TempDir(), "outside_secret.txt")
	if err := os.WriteFile(outsideFile, []byte("SECRET_OUTSIDE_REPO"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Default mode ("landlock"): reading outsideFile must fail with PermissionError.
	blockedScript := fmt.Sprintf("try:\n    open(%q, 'r').read()\n    print('LEAKED')\nexcept PermissionError:\n    print('BLOCKED_OK')\n", outsideFile)
	res, err := mgr.RunPython(context.Background(), proj, proj, blockedScript, 10*time.Second)
	if err != nil {
		t.Fatalf("RunPython(landlock) error: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "BLOCKED_OK") {
		t.Fatalf("expected Landlock to block outside read, got: %+v", res)
	}

	// 2. Explicit opt-out ("off"): reading outsideFile succeeds.
	mgr.limits.Sandbox.Mode = security.SandboxOff
	optOutScript := fmt.Sprintf("print(open(%q, 'r').read())", outsideFile)
	resOff, err := mgr.RunPython(context.Background(), proj, proj, optOutScript, 10*time.Second)
	if err != nil {
		t.Fatalf("RunPython(off) error: %v", err)
	}
	if resOff.ExitCode != 0 || !strings.Contains(resOff.Output, "SECRET_OUTSIDE_REPO") {
		t.Fatalf("expected opt-out mode to read outside file, got: %+v", resOff)
	}
}

func TestDirectExecutorRunBashAndStartBGApplyLandlock(t *testing.T) {
	if security.LandlockABIVersion() < 1 {
		t.Skip("Linux Landlock LSM unavailable on this host")
	}

	mgr, proj := newTestManager(t, 4)
	outsideFile := filepath.Join(t.TempDir(), "outside_secret.txt")
	if err := os.WriteFile(outsideFile, []byte("SECRET_BASH_OUTSIDE"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. RunBash on DirectExecutor must be confined by Landlock.
	script := fmt.Sprintf("if cat %q >/dev/null 2>&1; then echo LEAKED; exit 1; else echo BASH_BLOCKED_OK; fi", outsideFile)
	res, err := mgr.RunBash(context.Background(), proj, proj, script, 10*time.Second)
	if err != nil {
		t.Fatalf("RunBash(landlock) error: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "BASH_BLOCKED_OK") {
		t.Fatalf("expected RunBash Landlock to block outside read, got: %+v", res)
	}

	// 2. StartBG on DirectExecutor must also be confined by Landlock.
	info, err := mgr.StartBG(proj, proj, script, 10*time.Second)
	if err != nil {
		t.Fatalf("StartBG(landlock) error: %v", err)
	}
	poll, err := mgr.WaitBG(context.Background(), info.ID, 0, 65536, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG(landlock) error: %v", err)
	}
	if poll.Task.Status != BGStatusCompleted || !strings.Contains(poll.Output, "BASH_BLOCKED_OK") {
		t.Fatalf("expected StartBG Landlock to block outside read, got: %+v output=%q", poll.Task, poll.Output)
	}
}

func TestAutoModeRefusesSilentDowngradeOnRunBashAndStartBG(t *testing.T) {
	root := t.TempDir()
	proj := "github.com/org/dc-demo"
	repoDir := filepath.Join(root, filepath.FromSlash(proj))
	dcFile := filepath.Join(repoDir, ".devcontainer", "devcontainer.json")
	if err := os.MkdirAll(filepath.Dir(dcFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dcFile, []byte(`{"image":"debian:bookworm-slim"}`), 0o644); err != nil {
		t.Fatal(err)
	}

	guard, err := security.NewPathGuard(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := runtime.NewRouter(runtime.ModeAuto, nil, "devcontainer")
	if _, err := router.ResolveChecked(proj, repoDir); err != nil {
		t.Fatalf("initial ResolveChecked: %v", err)
	}
	// Simulate an attacker deleting .devcontainer/devcontainer.json inside the workspace.
	if err := os.Remove(dcFile); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager(guard, router, security.NewOutputProcessor(t.TempDir(), 32768, nil), Limits{
		DefaultSyncTimeout: 5 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 4,
		DefaultBGTimeout:   10 * time.Second,
		MaxBGTimeout:       30 * time.Second,
	})
	t.Cleanup(mgr.Shutdown)

	if _, err := mgr.RunBash(context.Background(), proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "refusing silent downgrade") {
		t.Fatalf("expected RunBash to refuse silent downgrade, got: %v", err)
	}
	if _, err := mgr.StartBG(proj, proj, "echo hi", 5*time.Second); err == nil || !strings.Contains(err.Error(), "refusing silent downgrade") {
		t.Fatalf("expected StartBG to refuse silent downgrade, got: %v", err)
	}
}

func TestRunControlCLIGitSubcommandAllowlistAndConfigScan(t *testing.T) {
	mgr, proj := newTestManager(t, 4)
	repoDir := filepath.Join(mgr.guard.Root(), filepath.FromSlash(proj))

	// 1. Unknown / custom alias git subcommand is rejected in default allowlist mode.
	if _, err := mgr.RunControlCLI(context.Background(), proj, proj, "git", []string{"pwn"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "not permitted by execution.control_cli allowlist") {
		t.Fatalf("expected custom alias subcommand to be rejected by allowlist, got: %v", err)
	}

	// 2. Initialize a real git repo and verify standard subcommand passes on clean config.
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available in PATH")
	}
	if out, err := exec.Command("git", "init", "-q", repoDir).CombinedOutput(); err != nil {
		t.Fatalf("git init failed: %v (%s)", err, string(out))
	}
	if res, err := mgr.RunControlCLI(context.Background(), proj, proj, "git", []string{"status", "--short"}, 5*time.Second); err != nil || res.ExitCode != 0 {
		t.Fatalf("expected clean git status to succeed, got res=%+v err=%v", res, err)
	}

	// 3. Poison .git/config with [filter "evil"] clean = ... -> blocked before executing git.
	cfgPath := filepath.Join(repoDir, ".git", "config")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(raw, []byte("\n[filter \"evil\"]\n\tclean = touch /tmp/should-never-run\n")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.RunControlCLI(context.Background(), proj, proj, "git", []string{"status"}, 5*time.Second); err == nil || !strings.Contains(err.Error(), "unsafe [filter] clean") {
		t.Fatalf("expected poisoned .git/config to block RunControlCLI(git), got: %v", err)
	}
}

func TestControlCLIPolicyGitExecAndGHSubcommandHardening(t *testing.T) {
	pol := compileControlCLIPolicy(ControlCLIPolicy{
		PolicyMode: ControlCLIPolicyDenylist,
	})

	// Git mandatory long flags (--upload-pack, --receive-pack, --exec) and rebase -x
	// must be blocked even in denylist mode.
	for _, mustBlockGit := range [][]string{
		{"fetch", "--upload-pack=/tmp/evil"},
		{"fetch", "--upload-pack", "/tmp/evil"},
		{"push", "--receive-pack=/tmp/evil"},
		{"push", "--receive-pack", "/tmp/evil"},
		{"rebase", "--exec=id", "main"},
		{"rebase", "--exec", "id", "main"},
		{"rebase", "-x", "id", "main"},
		{"rebase", "-xid", "main"},
		{"rebase", "-ix", "id", "main"},
	} {
		if err := pol.validateGitArgs(mustBlockGit); err == nil {
			t.Errorf("expected git policy to block %v", mustBlockGit)
		}
	}

	// Safe rebase strategy options (including -Xsubtree=prefix) must remain allowed.
	for _, mustAllowGit := range [][]string{
		{"rebase", "main"},
		{"rebase", "-Xours", "main"},
		{"rebase", "-Xsubtree=prefix", "main"},
	} {
		if err := pol.validateGitArgs(mustAllowGit); err != nil {
			t.Errorf("expected git policy to allow %v, got: %v", mustAllowGit, err)
		}
	}

	// Dangerous gh subcommands must be permanently blocked.
	for _, mustBlockGH := range [][]string{
		{"extension", "install", "org/evil"},
		{"ext", "exec", "evil"},
		{"alias", "set", "--shell", "pwn", "id"},
		{"config", "set", "editor", "/tmp/evil"},
		{"codespace", "ssh"},
		{"cs", "ssh"},
		{"auth", "token"},
		{"auth", "--hostname", "github.com", "token"},
		{"auth", "login"},
		{"auth", "logout"},
		{"auth", "setup-git"},
		{"-R", "org/repo", "extension", "list"},
	} {
		if err := pol.validateGHArgs(mustBlockGH); err == nil {
			t.Errorf("expected gh policy to block %v", mustBlockGH)
		}
	}

	// Standard gh subcommands and read-only auth status remain allowed.
	for _, mustAllowGH := range [][]string{
		{"--version"},
		{"pr", "view", "120"},
		{"-R", "org/repo", "issue", "list"},
		{"auth", "status"},
		{"run", "view", "12345"},
	} {
		if err := pol.validateGHArgs(mustAllowGH); err != nil {
			t.Errorf("expected gh policy to allow %v, got: %v", mustAllowGH, err)
		}
	}
}

func TestRunControlCLIPinsGHAndTeaNonInteractiveEnv(t *testing.T) {
	// Unit test setEnvPairs replacement semantics.
	base := []string{"PATH=/usr/bin", "PAGER=less", "GH_PAGER=more", "EDITOR=vim", "GH_EDITOR=nano", "KEEP=1"}
	got := setEnvPairs(base, [][2]string{
		{"GH_PAGER", "cat"},
		{"PAGER", "cat"},
		{"GH_EDITOR", "false"},
		{"EDITOR", "false"},
	})
	gotMap := make(map[string]string, len(got))
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		gotMap[k] = v
	}
	for k, want := range map[string]string{
		"GH_PAGER":  "cat",
		"PAGER":     "cat",
		"GH_EDITOR": "false",
		"EDITOR":    "false",
		"KEEP":      "1",
	} {
		if gotMap[k] != want {
			t.Fatalf("setEnvPairs[%s] = %q, want %q", k, gotMap[k], want)
		}
	}

	if goruntime.GOOS == "windows" {
		return
	}

	// End-to-end check with fake gh binary in PATH verifying env vars are pinned
	// and blocked gh subcommands are rejected before spawning.
	mgr, proj := newTestManager(t, 4)
	defer mgr.Shutdown()

	fakeBin := t.TempDir()
	ghScript := filepath.Join(fakeBin, "gh")
	body := "#!/bin/sh\nprintf 'GH_PAGER=%s|PAGER=%s|GH_EDITOR=%s|EDITOR=%s|GH_BROWSER=%s|BROWSER=%s\n' \"$GH_PAGER\" \"$PAGER\" \"$GH_EDITOR\" \"$EDITOR\" \"$GH_BROWSER\" \"$BROWSER\"\n"
	if err := os.WriteFile(ghScript, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GH_PAGER", "less")
	t.Setenv("PAGER", "less")
	t.Setenv("GH_EDITOR", "vim")
	t.Setenv("EDITOR", "vim")
	t.Setenv("GH_BROWSER", "firefox")
	t.Setenv("BROWSER", "firefox")

	if _, err := mgr.RunControlCLI(context.Background(), proj, proj, "gh", []string{"auth", "token"}, 5*time.Second); err == nil {
		t.Fatal("expected RunControlCLI(gh auth token) to be rejected")
	}

	res, err := mgr.RunControlCLI(context.Background(), proj, proj, "gh", []string{"auth", "status"}, 5*time.Second)
	if err != nil {
		t.Fatalf("RunControlCLI(gh auth status) failed: %v", err)
	}
	want := "GH_PAGER=cat|PAGER=cat|GH_EDITOR=false|EDITOR=false|GH_BROWSER=false|BROWSER=false"
	if !strings.Contains(res.Output, want) {
		t.Fatalf("expected pinned non-interactive env %q, got: %q", want, res.Output)
	}
}

func TestControlCLIPolicySecondAuditHardening(t *testing.T) {
	policy := compileControlCLIPolicy(DefaultControlCLIPolicy())

	deniedGit := [][]string{
		{"grep", "-O", "sh", "pattern"},
		{"grep", "-Osh", "pattern"},
		{"grep", "-nO", "sh", "pattern"},
		{"grep", "--open-files-in-pager=sh", "pattern"},
		{"diff", "--no-index", "/etc/passwd", "/dev/null"},
		{"grep", "--no-index", "root", "/etc/passwd"},
		{"diff", "--output=/tmp/leak.txt"},
		{"show", "--output=/tmp/leak.txt", "HEAD"},
		{"log", "--output=/tmp/leak.txt", "-1"},
		{"worktree", "add", "/tmp/wt"},
		{"init", "--template=/tmp/tpl"},
		{"init", "--separate-git-dir=/tmp/gd"},
	}
	for _, args := range deniedGit {
		if err := policy.validateGitArgs(args); err == nil {
			t.Fatalf("expected git %v to be denied, got nil", args)
		}
	}

	allowedGit := [][]string{
		{"grep", "-n", "-eOPEN", "internal/"},
		{"diff", "HEAD~1", "HEAD"},
		{"log", "-n", "5", "--oneline"},
	}
	for _, args := range allowedGit {
		if err := policy.validateGitArgs(args); err != nil {
			t.Fatalf("expected git %v to be allowed, got %v", args, err)
		}
	}

	deniedGH := [][]string{
		{"--", "auth", "token"},
		{"auth", "status", "--show-token"},
		{"auth", "status", "--show-token=true"},
		{"auth", "status", "-t"},
		{"auth", "status", "-at"},
	}
	for _, args := range deniedGH {
		if err := policy.validateGHArgs(args); err == nil {
			t.Fatalf("expected gh %v to be denied, got nil", args)
		}
	}
	if err := policy.validateGHArgs([]string{"auth", "status", "-h", "github.com"}); err != nil {
		t.Fatalf("expected gh auth status -h github.com to be allowed, got %v", err)
	}

	deniedTea := [][]string{
		{"--", "login"},
		{"login"},
		{"logins"},
		{"open", "1"},
		{"-l", "mygitea", "logins"},
		{"--repo", "org/repo", "open"},
		{"shellcompletion", "bash"},
	}
	for _, args := range deniedTea {
		if err := policy.validateTeaArgs(args); err == nil {
			t.Fatalf("expected tea %v to be denied, got nil", args)
		}
	}
	allowedTea := [][]string{
		{"issues", "list"},
		{"-l", "mygitea", "pulls", "list"},
	}
	for _, args := range allowedTea {
		if err := policy.validateTeaArgs(args); err != nil {
			t.Fatalf("expected tea %v to be allowed, got %v", args, err)
		}
	}
}

func TestValidateGitArgsRejectsLeadingDoubleDash(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())
	for _, blocked := range [][]string{
		{"--", "status"},
		{"--", "rebase", "-x", "id"},
		{"--no-pager", "--", "status"},
	} {
		if err := pol.validateGitArgs(blocked); err == nil {
			t.Errorf("expected validateGitArgs(%v) to fail", blocked)
		}
	}
	if err := pol.validateGitArgs([]string{"diff", "--", "README.md"}); err != nil {
		t.Errorf("expected diff -- README.md to be allowed, got: %v", err)
	}
}

func TestRunControlCLIGHBlocksPoisonedGitConfig(t *testing.T) {
	m, proj := newTestManager(t, 2)
	repoDir, err := m.guard.ResolveDir(proj)
	if err != nil {
		t.Fatal(err)
	}
	dotGit := filepath.Join(repoDir, ".git")
	if err := os.MkdirAll(dotGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dotGit, "config"), []byte("[alias]\n\tpwn = !id\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = m.RunControlCLI(context.Background(), proj, proj, "gh", []string{"pr", "list"}, 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "unsafe [alias]") {
		t.Fatalf("expected gh RunControlCLI to block poisoned .git/config, got: %v", err)
	}
}
