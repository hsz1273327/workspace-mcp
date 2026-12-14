package task

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestControlCLIPolicy_GitGlobalFlagsAndTools_R14(t *testing.T) {
	pol := compileControlCLIPolicy(ControlCLIPolicy{
		PolicyMode: ControlCLIPolicyDenylist,
	})

	blocked := [][]string{
		{"--namespace", "foo", "config", "--list"},
		{"--namespace=foo", "status"},
		{"--super-prefix", "foo/", "config", "--list"},
		{"--attr-source", "HEAD", "config", "--list"},
		{"--list-cmds=main", "status"},
		{"difftool", "--no-prompt"},
		{"mergetool"},
	}
	for _, args := range blocked {
		if err := pol.validateGitArgs(args); err == nil {
			t.Fatalf("expected git args %v to be blocked in denylist mode", args)
		}
	}
}

func TestControlCLIPolicy_GHandTeaGlobalFlags_R14(t *testing.T) {
	pol := compileControlCLIPolicy(DefaultControlCLIPolicy())

	ghBlocked := [][]string{
		{"--unknown", "foo", "extension", "install", "evil"},
		{"auth", "--unknown", "foo", "token"},
		{"-R", "org/repo", "extension", "list"},
		{"--repo=org/repo", "alias", "set", "x", "!sh"},
	}
	for _, args := range ghBlocked {
		if err := pol.validateGHArgs(args); err == nil {
			t.Fatalf("expected gh args %v to be blocked", args)
		}
	}

	ghAllowed := [][]string{
		{"-R", "org/repo", "pr", "list"},
		{"--repo=org/repo", "issue", "view", "1"},
		{"auth", "status", "-h", "github.com"},
		{"--version"},
	}
	for _, args := range ghAllowed {
		if err := pol.validateGHArgs(args); err != nil {
			t.Fatalf("expected gh args %v to be allowed, got: %v", args, err)
		}
	}

	teaBlocked := [][]string{
		{"--config", "/tmp/tea.yml", "login", "list"},
		{"--config=/tmp/tea.yml", "logins"},
		{"--unknown", "foo", "login"},
		{"-l", "mygitea", "open", "1"},
	}
	for _, args := range teaBlocked {
		if err := pol.validateTeaArgs(args); err == nil {
			t.Fatalf("expected tea args %v to be blocked", args)
		}
	}

	teaAllowed := [][]string{
		{"--config", "/tmp/tea.yml", "issues", "list"},
		{"--config=/tmp/tea.yml", "pulls", "list"},
		{"-l", "mygitea", "issues", "list"},
		{"--version"},
	}
	for _, args := range teaAllowed {
		if err := pol.validateTeaArgs(args); err != nil {
			t.Fatalf("expected tea args %v to be allowed, got: %v", args, err)
		}
	}
}

func TestShellGuard_EnvSplitStringAndShellOptions_R14(t *testing.T) {
	blocked := []string{
		`env -S 'gh auth token'`,
		`env --split-string='gh auth token'`,
		`env --split-string 'tea login list'`,
		`env -iS 'gh pr list'`,
		`env -S'gh pr list'`,
		`bash -o pipefail -c 'gh auth token'`,
		`bash +o errexit -c 'tea issues list'`,
		`bash -O extglob -c 'gh pr list'`,
		`bash --rcfile /tmp/rc -c 'gh auth token'`,
		`bash --init-file=/tmp/rc -c 'tea pr list'`,
		`bash -eo pipefail -c 'gh auth token'`,
		`sh -o nounset -c 'gh auth token'`,
	}
	for _, cmd := range blocked {
		if _, ok := detectForbiddenShellCLI(cmd); !ok {
			t.Fatalf("expected shell_guard to block %q", cmd)
		}
	}

	allowed := []string{
		`env -S 'go test ./...'`,
		`env --split-string='echo hello'`,
		`bash -o pipefail -c 'go test ./...'`,
		`bash +o errexit -O extglob -c 'echo ok'`,
		`bash --rcfile /tmp/rc -c 'echo ok'`,
	}
	for _, cmd := range allowed {
		if fb, ok := detectForbiddenShellCLI(cmd); ok {
			t.Fatalf("expected shell_guard to allow %q, got forbidden=%q", cmd, fb)
		}
	}
}

func TestSyncOutputBuffer_SpillsFullRedactedLogWithoutDroppingHead_R14(t *testing.T) {
	wsRoot := t.TempDir()
	logDir := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, nil)
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	outProc := security.NewOutputProcessor(logDir, 80, nil)
	outProc.AddRedactValues("TOP_SECRET_TOKEN_12345")
	mgr := NewManager(guard, runtime.NewRouter(runtime.ModeDirect, nil, ""), outProc, Limits{})

	buf := mgr.newSyncOutputBufferWithLimit("sync-spill-test", nil, 128)
	head := "HEAD_MARKER_START:" + strings.Repeat("a", 60) + "\n"
	mid := "MIDDLE_SECRET=TOP_SECRET_TOKEN_12345\n" + strings.Repeat("b", 120) + "\n"
	tail := strings.Repeat("c", 60) + ":TAIL_MARKER_END\n"
	_, _ = buf.Write([]byte(head))
	_, _ = buf.Write([]byte(mid))
	_, _ = buf.Write([]byte(tail))

	inline, truncated, logPath, err := mgr.finalizeSyncOutput("sync-spill-test", buf)
	if err != nil {
		t.Fatalf("finalizeSyncOutput: %v", err)
	}
	if !truncated || logPath == "" {
		t.Fatalf("expected truncated=true and non-empty logPath, got truncated=%v logPath=%q", truncated, logPath)
	}
	if !strings.Contains(inline, "HEAD_MARKER_START") || !strings.Contains(inline, "TAIL_MARKER_END") {
		t.Fatalf("expected inline head+tail markers, got: %q", inline)
	}

	persisted, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read spilled log: %v", err)
	}
	persistedStr := string(persisted)
	if !strings.HasPrefix(persistedStr, "HEAD_MARKER_START:") {
		t.Fatalf("spilled log dropped leading bytes: %q", persistedStr[:min(40, len(persistedStr))])
	}
	if !strings.HasSuffix(persistedStr, ":TAIL_MARKER_END\n") {
		t.Fatalf("spilled log missing tail")
	}
	if strings.Contains(persistedStr, "TOP_SECRET_TOKEN_12345") {
		t.Fatalf("spilled log leaked secret")
	}
}

func TestAbortUnregisteredBGTask_RemovesOrphanLogFile_R14(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "orphan.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	bt := &bgTask{
		info:    BGTaskInfo{LogPath: logPath},
		logFile: f,
	}
	abortUnregisteredBGTask(bt)
	if _, err := os.Stat(logPath); !os.IsNotExist(err) {
		t.Fatalf("expected orphan log %q to be removed, stat err=%v", logPath, err)
	}
}
