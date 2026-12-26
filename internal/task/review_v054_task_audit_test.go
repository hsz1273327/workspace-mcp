package task

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/subagent"
)

func initAuditGitRepo(t *testing.T) (string, string) {
	t.Helper()
	ws := t.TempDir()
	repo := filepath.Join(ws, "github.com", "owner", "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "master")
	return ws, repo
}

func newAuditManager(t *testing.T, ws string) *Manager {
	t.Helper()
	guard, err := security.NewPathGuard(ws, config.UnrestrictedAllowlist())
	if err != nil {
		t.Fatal(err)
	}
	m := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{})
	m.controlPolicy.gitCommitPolicy = GitCommitPolicy{
		Enabled:             true,
		PublicSurfaceGlobs:  []string{"internal/mcp/**"},
		DocGlobs:            []string{"README.md", "README.zh-CN.md"},
		DocsReviewedTrailer: "Docs-Reviewed: verified",
	}
	return m
}

func TestVerifyCheckpointEvidenceDocs_RootCommitAndMergeCommit(t *testing.T) {
	ws, repo := initAuditGitRepo(t)
	m := newAuditManager(t, ws)

	if err := os.MkdirAll(filepath.Join(repo, "internal", "mcp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "server.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("add", ".")
	run("commit", "-m", "root commit touching public surface without docs")

	_, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", "")
	if err == nil {
		t.Fatal("expected root commit docs checkpoint without docs/trailer to fail closed")
	}

	run("commit", "--amend", "-m", "root commit with trailer\n\nDocs-Reviewed: verified")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err != nil {
		t.Fatalf("expected root commit with Docs-Reviewed trailer to pass, got %v", err)
	}

	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("# demo\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "README.md")
	run("commit", "-m", "add readme")
	run("checkout", "-b", "topic")
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", ".")
	run("commit", "-m", "add tool")
	run("checkout", "master")
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("note\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "notes.txt")
	run("commit", "-m", "add note")
	run("merge", "--no-ff", "topic", "-m", "merge topic")

	_, _, err = m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", "")
	if err == nil {
		t.Fatal("expected merge commit docs checkpoint with public-surface changes and no docs/trailer to fail closed")
	}

	run("commit", "--amend", "-m", "merge topic\n\nDocs-Reviewed: verified")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err != nil {
		t.Fatalf("expected merge commit with Docs-Reviewed trailer to pass, got %v", err)
	}
}

func TestVerifyCheckpointEvidenceDocs_StagedDoesNotMaskUnstagedOrUntracked(t *testing.T) {
	ws, repo := initAuditGitRepo(t)
	m := newAuditManager(t, ws)

	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	run("add", "notes.txt")
	run("commit", "-m", "base")

	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("updated\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "notes.txt")
	if err := os.MkdirAll(filepath.Join(repo, "internal", "mcp"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "new_tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", "")
	if err == nil {
		t.Fatal("expected staged non-public edit not to mask untracked public-surface file")
	}

	// Verify unstaged public-surface change is not masked by staged non-public edit.
	if err := os.Remove(filepath.Join(repo, "internal", "mcp", "new_tool.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "unstaged_tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "internal/mcp/unstaged_tool.go")
	run("commit", "-m", "seed tracked public file\n\nDocs-Reviewed: verified")
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "unstaged_tool.go"), []byte("package mcp // changed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "notes.txt"), []byte("updated again\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "notes.txt")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err == nil {
		t.Fatal("expected staged non-public edit not to mask unstaged public-surface file")
	}

	// Restore tracked public file, commit a public change without docs/trailer,
	// then verify neither an untracked scratch file nor a staged non-public edit masks HEAD.
	run("checkout", "--", "internal/mcp/unstaged_tool.go")
	run("reset", "HEAD", "--", "notes.txt")
	if err := os.WriteFile(filepath.Join(repo, "internal", "mcp", "head_tool.go"), []byte("package mcp\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run("add", "internal/mcp/head_tool.go")
	run("commit", "-m", "head commit touching public surface without docs")
	if err := os.WriteFile(filepath.Join(repo, "scratch.txt"), []byte("scratch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err == nil {
		t.Fatal("expected untracked scratch file not to mask HEAD public-surface change")
	}
	run("add", "notes.txt")
	if _, _, err := m.verifyCheckpointEvidence(context.Background(), "github.com/owner/repo", repo, repo, "docs", "", "", ""); err == nil {
		t.Fatal("expected staged non-public edit not to mask HEAD public-surface change")
	}
}

func TestBuildGitBranchWorktreeArgs_ResetPathsValidation(t *testing.T) {
	repo := t.TempDir()
	for _, badMode := range []string{"hard", "soft"} {
		_, _, err := buildGitBranchWorktreeArgs("reset", repo, GitWorkflowRequest{
			Action:    "reset",
			ResetMode: badMode,
			Paths:     []string{"README.md"},
		})
		if err == nil {
			t.Fatalf("expected reset with paths and reset_mode=%q to be rejected", badMode)
		}
	}
	args, _, err := buildGitBranchWorktreeArgs("reset", repo, GitWorkflowRequest{
		Action: "reset",
		Ref:    "HEAD~1",
		Paths:  []string{"README.md"},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	got := strings.Join(args, " ")
	if got != "reset HEAD~1 -- README.md" {
		t.Fatalf("expected 'reset HEAD~1 -- README.md', got %q", got)
	}
}

func TestWorkflowCreateIssue_DryRunRejectsGiteaLabelComma(t *testing.T) {
	ws, repo := initAuditGitRepo(t)
	m := newAuditManager(t, ws)

	_, err := m.workflowCreateIssue(context.Background(), "git.example.com/owner/repo", repo, repo, ForgePlatformGitea, ForgeWorkflowRequest{
		Action:      "create_issue",
		Title:       "Test",
		Background:  "bg",
		Scope:       "scope",
		Checkpoints: []WorkflowCheckpointInput{{Kind: "dev", Text: "do work"}},
		Labels:      []string{"bug,urgent"},
		DryRun:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "','") {
		t.Fatalf("expected dry_run on Gitea to reject comma in label, got err=%v", err)
	}
}

func TestSummaryHasErrorStopReason(t *testing.T) {
	cases := []struct {
		name    string
		summary string
		want    bool
	}{
		{
			name:    "empty summary",
			summary: "",
			want:    false,
		},
		{
			name:    "error stop reason without final output",
			summary: "Session ID: sess-1\nStop Reason: error\nError: UND_ERR_SOCKET",
			want:    true,
		},
		{
			name:    "error stop reason case-insensitive before final output",
			summary: "Session ID: sess-2\n  stop reason: Error  \n\nFinal Output:\npartial",
			want:    true,
		},
		{
			name:    "normal stop quoting error stop reason in final output",
			summary: "Session ID: sess-3\nStop Reason: stop\n\nFinal Output:\nFixed handling of Stop Reason: error.",
			want:    false,
		},
		{
			name:    "leading final output with no metadata header",
			summary: "Final Output:\nStop Reason: error",
			want:    false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := summaryHasErrorStopReason(tc.summary); got != tc.want {
				t.Fatalf("summaryHasErrorStopReason() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestGitHasHeadStrict_Contract(t *testing.T) {
	_, repo := initAuditGitRepo(t)

	// 1. Unborn HEAD (exit code 1) -> (false, nil).
	hasHead, err := gitHasHeadStrict(context.Background(), repo, repo, os.Environ())
	if err != nil || hasHead {
		t.Fatalf("unborn repo: got (%v, %v), want (false, nil)", hasHead, err)
	}

	// 2. Repo with a commit -> (true, nil).
	if err := os.WriteFile(filepath.Join(repo, "README.md"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("add", "README.md")
	runGit("commit", "-m", "init")
	hasHead, err = gitHasHeadStrict(context.Background(), repo, repo, os.Environ())
	if err != nil || !hasHead {
		t.Fatalf("committed repo: got (%v, %v), want (true, nil)", hasHead, err)
	}

	// 3. Non-repository directory (exit code 128) -> (false, error).
	nonRepo := t.TempDir()
	hasHead, err = gitHasHeadStrict(context.Background(), nonRepo, nonRepo, os.Environ())
	if err == nil || hasHead {
		t.Fatalf("non-repo dir: got (%v, %v), want (false, non-nil err)", hasHead, err)
	}

	// 4. Cancelled context -> (false, error).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	hasHead, err = gitHasHeadStrict(ctx, repo, repo, os.Environ())
	if err == nil || hasHead {
		t.Fatalf("cancelled ctx: got (%v, %v), want (false, non-nil err)", hasHead, err)
	}
}

func TestStreamRedactor_ScrubsChunkSplitJSONEscapedSecret(t *testing.T) {
	secret := "sk-stream-6078"
	t.Setenv("TEST_REV6078_STREAM_KEY", secret)

	eng, err := subagent.NewEngine(config.SubagentConfig{
		Enabled:    true,
		Runtime:    "direct",
		APIKeyEnvs: []string{"TEST_REV6078_STREAM_KEY"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Fully \uXXXX-escape every byte of secret so it expands 6x across arbitrary chunk boundaries.
	var escaped strings.Builder
	for i := 0; i < len(secret); i++ {
		escaped.WriteString(`\u00`)
		const hexDigits = "0123456789abcdef"
		escaped.WriteByte(hexDigits[secret[i]>>4])
		escaped.WriteByte(hexDigits[secret[i]&0x0f])
	}
	escStr := escaped.String()
	// Prepend > RedactMaxLen filler so streamRedactor.drain actually drains across the overlap boundary.
	payload := strings.Repeat("x", eng.RedactMaxLen()+64) + `|{"type":"message_end","text":"prefix ` + escStr + ` suffix"}` + "\n"

	logPath := filepath.Join(t.TempDir(), "stream.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("os.Create: %v", err)
	}
	defer func() { _ = logFile.Close() }()
	buf := newLockedBufferWithRedactor(64*1024, logFile, eng.RedactSecrets, eng.RedactMaxLen())
	// Feed small 7-byte chunks so the 6x-expanded escaped secret spans multiple writes.
	for i := 0; i < len(payload); i += 7 {
		end := i + 7
		if end > len(payload) {
			end = len(payload)
		}
		if _, wErr := buf.Write([]byte(payload[i:end])); wErr != nil {
			t.Fatalf("buf.Write: %v", wErr)
		}
	}
	if err := buf.Close(); err != nil {
		t.Fatalf("buf.Close: %v", err)
	}

	chunk := string(buf.Bytes())
	if strings.Contains(chunk, secret) || strings.Contains(chunk, escStr) {
		t.Fatalf("lockedBuffer leaked chunk-split escaped secret: %q", chunk)
	}
	if !strings.Contains(chunk, "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in lockedBuffer output, got %q", chunk)
	}
	logBytes, rErr := os.ReadFile(logPath)
	if rErr != nil {
		t.Fatalf("read log file: %v", rErr)
	}
	logStr := string(logBytes)
	if strings.Contains(logStr, secret) || strings.Contains(logStr, escStr) {
		t.Fatalf("persisted task log leaked chunk-split escaped secret: %q", logStr)
	}
}

func TestStreamRedactor_ScrubsFullyJSONEscapedBridgeTokenAt383Boundary(t *testing.T) {
	bridgeToken := strings.Repeat("a1", BridgeTokenHexLen/2)
	var escaped strings.Builder
	for i := 0; i < len(bridgeToken); i++ {
		fmt.Fprintf(&escaped, "\\u%04x", bridgeToken[i])
	}
	escToken := escaped.String()
	singleLayerLen := BridgeTokenHexLen * 6
	if len(escToken) != singleLayerLen {
		t.Fatalf("expected %d-byte single-layer escaped bridge token, got %d", singleLayerLen, len(escToken))
	}

	var nilEng *subagent.Engine
	redactFn := func(p []byte) []byte {
		return nilEng.RedactSecretsWithExtra(p, bridgeToken)
	}
	// Prepend > BridgeTokenMaxEscapedLen filler so the first Write triggers drain across the overlap boundary.
	prefix := strings.Repeat("x", BridgeTokenMaxEscapedLen+64) + "|prefix="
	payload := prefix + escToken + "=suffix"
	splitAt := len(prefix) + singleLayerLen - 1 // exact 383/1 boundary of the 384-byte escaped token

	logPath := filepath.Join(t.TempDir(), "bridge-383.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log file: %v", err)
	}
	buf := newLockedBufferWithRedactor(64*1024, logFile, redactFn, BridgeTokenMaxEscapedLen)
	if _, err := buf.Write([]byte(payload[:splitAt])); err != nil {
		t.Fatalf("buf.Write part1: %v", err)
	}
	if _, err := buf.Write([]byte(payload[splitAt:])); err != nil {
		t.Fatalf("buf.Write part2: %v", err)
	}
	if err := buf.Close(); err != nil {
		t.Fatalf("buf.Close: %v", err)
	}

	got := string(buf.Bytes())
	if strings.Contains(got, bridgeToken) || strings.Contains(got, `\u0061`) || !strings.Contains(got, "|prefix=[REDACTED]=suffix") {
		t.Fatalf("lockedBuffer leaked 383/1 split escaped bridge token: %q", got)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if strings.Contains(string(logBytes), bridgeToken) || strings.Contains(string(logBytes), `\u0061`) {
		t.Fatalf("persisted log leaked 383/1 split escaped bridge token: %q", string(logBytes))
	}
}

func TestStreamRedactor_ScrubsFourLayerU005cChainBridgeToken(t *testing.T) {
	bridgeToken := strings.Repeat("a1", BridgeTokenHexLen/2)
	var escaped strings.Builder
	for i := 0; i < len(bridgeToken); i++ {
		fmt.Fprintf(&escaped, `\u005cu005cu005cu00%02x`, bridgeToken[i])
	}
	escToken := escaped.String()
	wantLen := BridgeTokenHexLen * (5*security.MaxJSONEscapeDecodeDepth + 1)
	if len(escToken) != wantLen {
		t.Fatalf("expected %d-byte 4-layer \\u005c-chain bridge token, got %d", wantLen, len(escToken))
	}
	if wantLen > BridgeTokenMaxEscapedLen {
		t.Fatalf("BridgeTokenMaxEscapedLen (%d) is smaller than 4-layer \\u005c-chain token (%d)", BridgeTokenMaxEscapedLen, wantLen)
	}

	var nilEng *subagent.Engine
	redactFn := func(p []byte) []byte {
		return nilEng.RedactSecretsWithExtra(p, bridgeToken)
	}
	// Prepend > BridgeTokenMaxEscapedLen filler so Write part1 triggers drain across the overlap boundary.
	prefix := strings.Repeat("x", BridgeTokenMaxEscapedLen+64) + "|prefix="
	payload := prefix + escToken + "=suffix"
	splitAt := len(prefix) + len(escToken) - 1

	logPath := filepath.Join(t.TempDir(), "bridge-4layer-u005c.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log file: %v", err)
	}
	buf := newLockedBufferWithRedactor(64*1024, logFile, redactFn, BridgeTokenMaxEscapedLen)
	if _, err := buf.Write([]byte(payload[:splitAt])); err != nil {
		t.Fatalf("buf.Write part1: %v", err)
	}
	if _, err := buf.Write([]byte(payload[splitAt:])); err != nil {
		t.Fatalf("buf.Write part2: %v", err)
	}
	if err := buf.Close(); err != nil {
		t.Fatalf("buf.Close: %v", err)
	}

	got := string(buf.Bytes())
	if strings.Contains(got, bridgeToken) || strings.Contains(got, `\u005c`) || !strings.Contains(got, "|prefix=[REDACTED]=suffix") {
		t.Fatalf("lockedBuffer leaked split 4-layer \\u005c-chain bridge token: %q", got)
	}
	logBytes, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if strings.Contains(string(logBytes), bridgeToken) || strings.Contains(string(logBytes), `\u005c`) {
		t.Fatalf("persisted log leaked split 4-layer \\u005c-chain bridge token: %q", string(logBytes))
	}
}

func TestStreamRedactor_ScrubsChunkSplitDoubleAndTripleEscapedSecret(t *testing.T) {
	secret := "sk-stream_multi_6276"
	t.Setenv("TEST_REV6276_STREAM_KEY", secret)
	eng, err := subagent.NewEngine(config.SubagentConfig{
		Enabled:       true,
		ReviewEnabled: true,
		Backend:       "pi",
		Runtime:       "direct",
		APIKeyEnvs:    []string{"TEST_REV6276_STREAM_KEY"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	encodeAll := func(s string, backslashes string) string {
		var b strings.Builder
		for i := 0; i < len(s); i++ {
			fmt.Fprintf(&b, "%su%04x", backslashes, s[i])
		}
		return b.String()
	}
	cases := []struct {
		name    string
		escaped string
	}{
		{"double_layer_full", encodeAll(secret, `\\`)},
		{"triple_layer_full", encodeAll(secret, `\\\\`)},
	}
	cases = append(cases, struct {
		name    string
		escaped string
	}{"quadruple_layer_full", encodeAll(secret, `\\\\\\\\`)})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// Prepend > RedactMaxLen filler so the first Write actually drains prefix while retaining the overlap tail.
			prefix := strings.Repeat("x", eng.RedactMaxLen()+64) + "|prefix="
			payload := prefix + tc.escaped + "=suffix"
			logPath := filepath.Join(t.TempDir(), tc.name+".log")
			logFile, err := os.Create(logPath)
			if err != nil {
				t.Fatalf("create log file: %v", err)
			}
			buf := newLockedBufferWithRedactor(64*1024, logFile, eng.RedactSecrets, eng.RedactMaxLen())
			// Split right at len(escaped)-1 to stress the exact overlap boundary.
			splitAt := len(prefix) + len(tc.escaped) - 1
			if _, err := buf.Write([]byte(payload[:splitAt])); err != nil {
				t.Fatalf("buf.Write part1: %v", err)
			}
			if _, err := buf.Write([]byte(payload[splitAt:])); err != nil {
				t.Fatalf("buf.Write part2: %v", err)
			}
			if err := buf.Close(); err != nil {
				t.Fatalf("buf.Close: %v", err)
			}
			got := string(buf.Bytes())
			if strings.Contains(got, secret) || strings.Contains(got, "u0073") || !strings.Contains(got, "|prefix=[REDACTED]=suffix") {
				t.Fatalf("lockedBuffer leaked chunk-split %s secret: %q", tc.name, got)
			}
			logBytes, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatalf("read log file: %v", err)
			}
			if strings.Contains(string(logBytes), secret) || strings.Contains(string(logBytes), "u0073") {
				t.Fatalf("persisted log leaked chunk-split %s secret: %q", tc.name, string(logBytes))
			}
		})
	}
}

func TestStartExternalBG_IdempotentRedactionWithPlaceholderSubstringSecret(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell command test")
	}
	t.Setenv("TEST_REV6204_BG_RED", "RED")
	eng, err := subagent.NewEngine(config.SubagentConfig{
		Enabled:       true,
		ReviewEnabled: true,
		Backend:       "pi",
		Runtime:       "direct",
		APIKeyEnvs:    []string{"TEST_REV6204_BG_RED"},
	}, t.TempDir(), nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	mgr := NewManager(nil, nil, security.NewOutputProcessor(t.TempDir(), 64*1024, nil), Limits{
		MaxBGTasks: 4,
	})
	rawJSON := `{"type":"message_end","message":{"role":"assistant","stopReason":"stop","content":[{"type":"text","text":"secret=RED \\\\ done"}]}}`
	info, err := mgr.StartExternalBG(ExternalBGOptions{
		IDPrefix:     "sub",
		Project:      "github.com/owner/repo",
		WorkDir:      t.TempDir(),
		CommandLabel: "idempotent-redaction-test",
		Timeout:      10 * time.Second,
		Prepare: func(ctx context.Context) (*exec.Cmd, func(), error) {
			return exec.CommandContext(ctx, "/bin/sh", "-c", "printf '%s\\n' '"+rawJSON+"'"), nil, nil
		},
		Redact:        eng.RedactSecrets,
		RedactMaxLen:  eng.RedactMaxLen(),
		FormatSummary: eng.FormatSummary,
	})
	if err != nil {
		t.Fatalf("StartExternalBG: %v", err)
	}
	waitRes, err := mgr.WaitBG(context.Background(), info.ID, 0, 64*1024, 10*time.Second)
	if err != nil {
		t.Fatalf("WaitBG: %v", err)
	}
	if strings.Contains(waitRes.Output, "[[REDACTED]") || !strings.Contains(waitRes.Output, "[REDACTED]") {
		t.Fatalf("StartExternalBG output corrupted [REDACTED] placeholder: %q", waitRes.Output)
	}
}
