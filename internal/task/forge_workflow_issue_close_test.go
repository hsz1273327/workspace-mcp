package task

import (
	"context"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestForgeWorkflowIssueCloseDuplicate(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("shell stub test is Unix-only")
	}
	wsRoot := t.TempDir()
	for _, rel := range []string{"github.com/owner/repo", "gitea.example.com/org/app"} {
		if err := os.MkdirAll(filepath.Join(wsRoot, rel), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}

	binDir := t.TempDir()
	argvLog := filepath.Join(t.TempDir(), "argv.log")
	// Fake gh dispatches on $1/$2 and honors FAKE_GH_FAIL_API / FAKE_GH_FAIL_COMMENT.
	fakeGH := "#!/bin/sh\n" +
		"printf 'CMD:%s\\n' \"$*\" >> \"" + argvLog + "\"\n" +
		"if [ \"$1\" = \"api\" ] && [ \"${FAKE_GH_FAIL_API:-}\" = \"1\" ]; then\n" +
		"  echo 'api boom' >&2; exit 1\n" +
		"fi\n" +
		"if [ \"$1\" = \"issue\" ] && [ \"$2\" = \"comment\" ] && [ \"${FAKE_GH_FAIL_COMMENT:-}\" = \"1\" ]; then\n" +
		"  echo 'comment boom' >&2; exit 1\n" +
		"fi\n" +
		"if [ \"$1\" = \"issue\" ] && [ \"$2\" = \"comment\" ]; then echo 'comment-url'; else echo '{\"state\":\"closed\",\"state_reason\":\"duplicate\"}'; fi\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/owner/repo", "gitea.example.com/org/app"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	mgr := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 4096, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	defer mgr.Shutdown()

	ctx := context.Background()

	// Validation rejections before subprocess exec.
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "github.com/owner/repo", IssueNumber: 181, DuplicateOf: -1}); err == nil {
		t.Fatal("expected negative duplicate_of to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "github.com/owner/repo", IssueNumber: 181, Reason: "duplicate", DuplicateOf: 181}); err == nil {
		t.Fatal("expected self-referencing duplicate_of to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "github.com/owner/repo", IssueNumber: 181, Reason: "completed", DuplicateOf: 215}); err == nil {
		t.Fatal("expected duplicate_of without reason=duplicate to fail")
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{Action: "issue_close", WorkDir: "gitea.example.com/org/app", IssueNumber: 181, DuplicateOf: 215}); err == nil {
		t.Fatal("expected Gitea duplicate_of to fail closed")
	}

	// GitHub duplicate close sends REST PATCH + comment; #2150 must NOT suppress #215 link.
	res, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 181,
		Reason:      "duplicate",
		DuplicateOf: 215,
		Body:        "Related to #2150.",
	})
	if err != nil {
		t.Fatalf("gh issue_close duplicate failed: %v", err)
	}
	if res.Action != "issue_close" || res.IssueNumber != 181 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !strings.Contains(res.CLIOutput, "comment-url") {
		t.Fatalf("expected comment output to be preserved in CLIOutput, got %q", res.CLIOutput)
	}
	loggedBytes, err := os.ReadFile(argvLog)
	if err != nil {
		t.Fatalf("read argv log: %v", err)
	}
	logged := string(loggedBytes)
	if !strings.Contains(logged, "api repos/owner/repo/issues/181 -X PATCH -f state=closed -f state_reason=duplicate") {
		t.Fatalf("expected gh api PATCH duplicate call, got:\n%s", logged)
	}
	if !strings.Contains(logged, "issue comment 181 --repo owner/repo --body Duplicate of #215") {
		t.Fatalf("expected duplicate comment call, got:\n%s", logged)
	}

	// reason=duplicate without duplicate_of and without body sends only PATCH (no comment).
	if err := os.WriteFile(argvLog, nil, 0o644); err != nil {
		t.Fatalf("reset argv log: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 182,
		Reason:      "duplicate",
	}); err != nil {
		t.Fatalf("gh issue_close duplicate without duplicate_of failed: %v", err)
	}
	loggedBytes, _ = os.ReadFile(argvLog)
	if strings.Contains(string(loggedBytes), "issue comment") {
		t.Fatalf("unexpected comment call without duplicate_of/body:\n%s", loggedBytes)
	}

	// PATCH failure must NOT post a comment.
	if err := os.WriteFile(argvLog, nil, 0o644); err != nil {
		t.Fatalf("reset argv log: %v", err)
	}
	t.Setenv("FAKE_GH_FAIL_API", "1")
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 183,
		Reason:      "duplicate",
		DuplicateOf: 215,
	}); err == nil {
		t.Fatal("expected PATCH failure to return error")
	}
	t.Setenv("FAKE_GH_FAIL_API", "0")
	loggedBytes, _ = os.ReadFile(argvLog)
	if strings.Contains(string(loggedBytes), "issue comment") {
		t.Fatalf("must not post comment after PATCH failure:\n%s", loggedBytes)
	}

	// Comment failure after successful PATCH surfaces explicit partial-failure guidance.
	t.Setenv("FAKE_GH_FAIL_COMMENT", "1")
	_, err = mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 184,
		Reason:      "duplicate",
		DuplicateOf: 215,
	})
	t.Setenv("FAKE_GH_FAIL_COMMENT", "0")
	if err == nil || !strings.Contains(err.Error(), "closed as duplicate, but posting comment failed") || !strings.Contains(err.Error(), "do not retry close") {
		t.Fatalf("expected partial-failure guidance error, got %v", err)
	}

	// Non-duplicate reason=not_planned continues to use `gh issue close --reason ... --comment ...`.
	if err := os.WriteFile(argvLog, nil, 0o644); err != nil {
		t.Fatalf("reset argv log: %v", err)
	}
	if _, err := mgr.RunForgeWorkflow(ctx, ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 185,
		Reason:      "not_planned",
		Body:        "Out of scope.",
	}); err != nil {
		t.Fatalf("gh issue_close not_planned failed: %v", err)
	}
	loggedBytes, _ = os.ReadFile(argvLog)
	if !strings.Contains(string(loggedBytes), "issue close 185 --repo owner/repo --reason not planned --comment Out of scope.") {
		t.Fatalf("expected gh issue close --reason not planned --comment, got:\n%s", loggedBytes)
	}
}

func TestForgeWorkflowIssueCloseTruncatedCommentLogID(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("shell stub test is Unix-only")
	}
	wsRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsRoot, "github.com/owner/repo"), 0o755); err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	// Close output is tiny; comment output exceeds OutputProcessor cap (64 bytes).
	fakeGH := "#!/bin/sh\n" +
		"if [ \"$1\" = \"issue\" ] && [ \"$2\" = \"comment\" ]; then\n" +
		"  printf 'COMMENT_START '; head -c 256 /dev/zero | tr '\\0' 'c'; printf ' COMMENT_END\\n'\n" +
		"else\n" +
		"  echo '{\"state\":\"closed\",\"state_reason\":\"duplicate\"}'\n" +
		"fi\n"
	if err := os.WriteFile(filepath.Join(binDir, "gh"), []byte(fakeGH), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/owner/repo"}))
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager(guard, nil, security.NewOutputProcessor(t.TempDir(), 64, nil), Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     10 * time.Second,
	})
	defer mgr.Shutdown()

	res, err := mgr.RunForgeWorkflow(context.Background(), ForgeWorkflowRequest{
		Action:      "issue_close",
		WorkDir:     "github.com/owner/repo",
		IssueNumber: 190,
		Reason:      "duplicate",
		DuplicateOf: 215,
	})
	if err != nil {
		t.Fatalf("issue_close with truncated comment failed: %v", err)
	}
	if !res.Truncated || res.LogID == "" || res.LogPath == "" {
		t.Fatalf("expected truncated comment log metadata on issue_close result, got %+v", res)
	}
	logRes, err := mgr.ReadLog(res.LogID, ReadLogOptions{Pattern: "COMMENT_END"})
	if err != nil || logRes.MatchCount != 1 {
		t.Fatalf("expected ReadLog(%q) to find COMMENT_END, err=%v res=%+v", res.LogID, err, logRes)
	}
}
