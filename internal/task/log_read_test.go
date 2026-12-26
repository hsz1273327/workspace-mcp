package task

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	taskrt "github.com/hsz1273327/workspace-mcp/internal/runtime"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReadLogSpilledPaginationTailAndANSI(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{TaskLogRetention: time.Hour})

	logPath := filepath.Join(logDir, "cli-42.log")
	payload := "\x1b[32malpha\x1b[0m\nline-two\n你好世界\nomega\n"
	if err := os.WriteFile(logPath, []byte(payload), 0o600); err != nil {
		t.Fatalf("write spilled log: %v", err)
	}
	mgr.registerSpilledLog("cli-42", "github.com/example/repo", logPath)

	// Offset pagination (cleaned ANSI by default)
	page1, err := mgr.ReadLog("cli-42", ReadLogOptions{
		Offset:   0,
		MaxBytes: 18,
	})
	if err != nil {
		t.Fatalf("ReadLog page1: %v", err)
	}
	if page1.Source != "spilled_sync" || page1.Project != "github.com/example/repo" {
		t.Fatalf("unexpected metadata: %+v", page1)
	}
	if page1.TotalBytes != int64(len(payload)) || page1.NextOffset != 18 || !page1.Truncated {
		t.Fatalf("unexpected pagination state: %+v", page1)
	}
	if !strings.Contains(page1.Output, "alpha") || strings.Contains(page1.Output, "\x1b[32m") {
		t.Fatalf("expected ANSI-cleaned output, got %q", page1.Output)
	}

	// Raw output preserves ANSI sequences verbatim
	rawPage, err := mgr.ReadLog("cli-42", ReadLogOptions{
		Offset:    0,
		MaxBytes:  18,
		RawOutput: true,
	})
	if err != nil {
		t.Fatalf("ReadLog raw: %v", err)
	}
	if !strings.Contains(rawPage.Output, "\x1b[32m") {
		t.Fatalf("expected raw ANSI escape in output, got %q", rawPage.Output)
	}

	// Tail mode honors UTF-8 boundaries
	tail, err := mgr.ReadLog("cli-42", ReadLogOptions{
		TailBytes: 12,
	})
	if err != nil {
		t.Fatalf("ReadLog tail: %v", err)
	}
	if !strings.HasSuffix(tail.Output, "omega\n") || strings.ContainsRune(tail.Output, '\uFFFD') {
		t.Fatalf("unexpected tail output: %q", tail.Output)
	}
}

func TestReadLogRegexSearchContextAndMaxMatches(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{})

	var sb strings.Builder
	for i := 1; i <= 30; i++ {
		if i%5 == 0 {
			fmt.Fprintf(&sb, "ERROR code=%d detail=boom\n", i)
		} else {
			fmt.Fprintf(&sb, "info line %d\n", i)
		}
	}
	logPath := filepath.Join(logDir, "sync-99.log")
	if err := os.WriteFile(logPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	mgr.registerSpilledLog("sync-99", "github.com/example/repo", logPath)

	ctxLines := 1
	maxMatches := 2
	res, err := mgr.ReadLog("sync-99", ReadLogOptions{
		Pattern:      `ERROR code=\d+`,
		ContextLines: &ctxLines,
		MaxMatches:   &maxMatches,
	})
	if err != nil {
		t.Fatalf("ReadLog search: %v", err)
	}
	if len(res.Matches) != 2 {
		t.Fatalf("expected 2 matches, got %d (%+v)", len(res.Matches), res.Matches)
	}
	if !res.Truncated {
		t.Fatalf("expected Truncated=true when max_matches stops scan early")
	}
	joinedCtx := strings.Join(res.Matches[0].Context, "\n")
	if res.Matches[0].Line != 5 || !strings.Contains(res.Matches[0].Snippet, "ERROR code=5") || !strings.Contains(joinedCtx, "info line 4") || !strings.Contains(joinedCtx, "info line 6") {
		t.Fatalf("expected 1 line of context around line 5, got %+v", res.Matches[0])
	}
}

func TestReadLogBGTaskAndSecurityChecks(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{})

	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "bg-read-1",
			Kind:    BGTaskKindShell,
			Project: "github.com/example/repo",
			Status:  BGStatusCompleted,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	close(bt.doneCh)
	_, _ = bt.buf.Write([]byte("line1\nneedle here\nline3\n"))
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	res, err := mgr.ReadLog("bg-read-1", ReadLogOptions{Pattern: "needle"})
	if err != nil {
		t.Fatalf("ReadLog bg task: %v", err)
	}
	if res.Source != "bg_task" || len(res.Matches) != 1 || res.Matches[0].Line != 2 {
		t.Fatalf("unexpected bg_task search result: %+v", res)
	}

	// RBAC denial
	deniedErr := errors.New("forbidden")
	_, err = mgr.ReadLog("bg-read-1", ReadLogOptions{
		Authorize: func(project string) error {
			if project == "github.com/example/repo" {
				return deniedErr
			}
			return nil
		},
	})
	if !errors.Is(err, deniedErr) {
		t.Fatalf("expected RBAC denial error, got %v", err)
	}

	// Invalid ID / path traversal rejection
	for _, badID := range []string{"", "../secret", "cli-1/../../etc/passwd", "bad id"} {
		if _, err := mgr.ReadLog(badID, ReadLogOptions{}); err == nil {
			t.Fatalf("expected ReadLog to reject invalid id %q", badID)
		}
	}

	// Symlink refusal via OpenTaskLogReadOnly
	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "secret.txt")
		if err := os.WriteFile(target, []byte("top-secret\n"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		linkPath := filepath.Join(logDir, "cli-link.log")
		if err := os.Symlink(target, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		mgr.registerSpilledLog("cli-link", "github.com/example/repo", linkPath)
		if _, err := mgr.ReadLog("cli-link", ReadLogOptions{}); err == nil {
			t.Fatalf("expected ReadLog to refuse symlink log path")
		}
	}
}

func TestReadLogGCAndConcurrentAccess(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{TaskLogRetention: 10 * time.Minute})

	oldPath := filepath.Join(logDir, "cli-old.log")
	if err := os.WriteFile(oldPath, []byte("old-data\n"), 0o600); err != nil {
		t.Fatalf("write old log: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(oldPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	mgr.registerSpilledLog("cli-old", "github.com/example/repo", oldPath)

	freshPath := filepath.Join(logDir, "cli-fresh.log")
	if err := os.WriteFile(freshPath, []byte("fresh-data\n"), 0o600); err != nil {
		t.Fatalf("write fresh log: %v", err)
	}
	mgr.registerSpilledLog("cli-fresh", "github.com/example/repo", freshPath)

	removed := mgr.CleanExpiredLogs(time.Now())
	if removed != 1 {
		t.Fatalf("expected 1 expired log removed, got %d", removed)
	}
	if _, err := mgr.ReadLog("cli-old", ReadLogOptions{}); err == nil {
		t.Fatalf("expected pruned cli-old log to be unreadable")
	}
	if res, err := mgr.ReadLog("cli-fresh", ReadLogOptions{}); err != nil || !strings.Contains(res.Output, "fresh-data") {
		t.Fatalf("expected cli-fresh to remain readable, got res=%+v err=%v", res, err)
	}

	// Concurrent register/read/GC stress test for -race
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				id := fmt.Sprintf("sync-%d-%d", worker, i)
				p := filepath.Join(logDir, id+".log")
				_ = os.WriteFile(p, []byte("concurrent payload\n"), 0o600)
				mgr.registerSpilledLog(id, "github.com/example/repo", p)
				_, _ = mgr.ReadLog(id, ReadLogOptions{TailBytes: 16})
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			mgr.CleanExpiredLogs(time.Now())
		}
	}()
	wg.Wait()
}

func TestReadLogSearchContextBudgetAndTruncMarker(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{})

	// 1. Match on line 1 with context_lines=3 must yield exactly 4 lines (line 1 + 3 after).
	var sb strings.Builder
	sb.WriteString("MATCH line 1\n")
	for i := 2; i <= 10; i++ {
		fmt.Fprintf(&sb, "after %d\n", i)
	}
	p1 := filepath.Join(logDir, "cli-ctx.log")
	if err := os.WriteFile(p1, []byte(sb.String()), 0o600); err != nil {
		t.Fatalf("write cli-ctx.log: %v", err)
	}
	mgr.registerSpilledLog("cli-ctx", "github.com/example/repo", p1)
	ctxLines := 3
	res, err := mgr.ReadLog("cli-ctx", ReadLogOptions{Pattern: "MATCH", ContextLines: &ctxLines})
	if err != nil {
		t.Fatalf("ReadLog cli-ctx: %v", err)
	}
	if len(res.Matches) != 1 || len(res.Matches[0].Context) != 4 {
		t.Fatalf("expected 1 match with exactly 4 context lines, got %+v", res.Matches)
	}

	// 2. First match exceeding max_bytes must be truncated within max_bytes.
	p2 := filepath.Join(logDir, "cli-big.log")
	bigLine := "HEAD-" + strings.Repeat("x", 4096) + "\n"
	if err := os.WriteFile(p2, []byte(bigLine), 0o600); err != nil {
		t.Fatalf("write cli-big.log: %v", err)
	}
	mgr.registerSpilledLog("cli-big", "github.com/example/repo", p2)
	bigRes, err := mgr.ReadLog("cli-big", ReadLogOptions{Pattern: "HEAD-", MaxBytes: 128})
	if err != nil {
		t.Fatalf("ReadLog cli-big: %v", err)
	}
	if len(bigRes.Matches) != 1 || !bigRes.Truncated {
		t.Fatalf("expected 1 truncated match, got %+v", bigRes)
	}
	totalCost := len(bigRes.Matches[0].Snippet)
	for _, cl := range bigRes.Matches[0].Context {
		totalCost += len(cl) + 1
	}
	if totalCost > 128 {
		t.Fatalf("expected first match total Snippet+Context cost <= 128 bytes, got %d (snippet=%d ctx=%+v)", totalCost, len(bigRes.Matches[0].Snippet), bigRes.Matches[0].Context)
	}

	// 2b. Tiny max_bytes (e.g. 3) must truncate even the "> N: " prefix to stay within budget.
	tinyRes, err := mgr.ReadLog("cli-big", ReadLogOptions{Pattern: "HEAD-", MaxBytes: 3})
	if err != nil {
		t.Fatalf("ReadLog cli-big tiny: %v", err)
	}
	if len(tinyRes.Matches) != 1 || !tinyRes.Truncated {
		t.Fatalf("expected 1 truncated match for MaxBytes=3, got %+v", tinyRes)
	}
	tinyCost := len(tinyRes.Matches[0].Snippet)
	for _, cl := range tinyRes.Matches[0].Context {
		tinyCost += len(cl) + 1
	}
	if tinyCost > 3 {
		t.Fatalf("expected tiny first match cost <= 3 bytes, got %d (%+v)", tinyCost, tinyRes.Matches[0])
	}

	// 3. Synthetic " ... [line truncated]" suffix must not spuriously match regex "truncated".
	p3 := filepath.Join(logDir, "cli-trunc.log")
	overlong := strings.Repeat("a", maxReadLogLineBytes+128) + "\n"
	if err := os.WriteFile(p3, []byte(overlong), 0o600); err != nil {
		t.Fatalf("write cli-trunc.log: %v", err)
	}
	mgr.registerSpilledLog("cli-trunc", "github.com/example/repo", p3)
	truncRes, err := mgr.ReadLog("cli-trunc", ReadLogOptions{Pattern: "truncated"})
	if err != nil {
		t.Fatalf("ReadLog cli-trunc: %v", err)
	}
	if len(truncRes.Matches) != 0 {
		t.Fatalf("expected synthetic truncation marker not to match regex, got %+v", truncRes.Matches)
	}
}

func TestReadLogMemBufBaseOffsetAndRuntimeGCPrune(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{TaskLogRetention: 10 * time.Minute})

	// memBuf with ring buffer wrap must report full TotalBytes and Truncated=true.
	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "bg-wrap-1",
			Kind:    BGTaskKindShell,
			Project: "github.com/example/repo",
			Status:  BGStatusCompleted,
		},
		buf:    newLockedBuffer(64, nil),
		doneCh: make(chan struct{}),
	}
	close(bt.doneCh)
	payload := strings.Repeat("0123456789abcdef", 10) // 160 bytes > 64-byte ring buffer
	_, _ = bt.buf.Write([]byte(payload))
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	res, err := mgr.ReadLog("bg-wrap-1", ReadLogOptions{Offset: 0, MaxBytes: 32})
	if err != nil {
		t.Fatalf("ReadLog bg-wrap-1: %v", err)
	}
	if res.TotalBytes != int64(len(payload)) || !res.Truncated {
		t.Fatalf("expected TotalBytes=%d Truncated=true, got %+v", len(payload), res)
	}

	// runtime_ops gcExpiredLogs must prune spilledLogs metadata for removed files.
	expPath := filepath.Join(logDir, "cli-gc-exp.log")
	if err := os.WriteFile(expPath, []byte("expired\n"), 0o600); err != nil {
		t.Fatalf("write expired log: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(expPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes: %v", err)
	}
	mgr.registerSpilledLog("cli-gc-exp", "github.com/example/repo", expPath)
	gcRes := &RuntimeGCResult{}
	mgr.gcExpiredLogs("expired_logs", false, nil, gcRes)
	if _, err := mgr.ReadLog("cli-gc-exp", ReadLogOptions{}); !errors.Is(err, ErrTaskNotFound) {
		t.Fatalf("expected ErrTaskNotFound after gcExpiredLogs prune, got %v", err)
	}

	// applySyncLogFields helper propagates Truncated/LogPath/LogID.
	fw := applySyncLogFields(&ForgeWorkflowResult{Action: "issue_comment"}, &SyncResult{
		Truncated: true,
		LogPath:   "/tmp/cli-7.log",
		LogID:     "cli-7",
	})
	if !fw.Truncated || fw.LogPath != "/tmp/cli-7.log" || fw.LogID != "cli-7" {
		t.Fatalf("unexpected ForgeWorkflowResult log fields: %+v", fw)
	}
}

func TestReadLogTailRespectsExplicitMaxBytes(t *testing.T) {
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(nil, nil, out, Limits{TaskLogRetention: time.Hour})

	payload := strings.Repeat("0123456789", 60) // 600 bytes
	p := filepath.Join(logDir, "cli-tailcap.log")
	if err := os.WriteFile(p, []byte(payload), 0o600); err != nil {
		t.Fatalf("write cli-tailcap.log: %v", err)
	}
	mgr.registerSpilledLog("cli-tailcap", "github.com/example/repo", p)

	// Explicit MaxBytes caps TailBytes on file-backed logs.
	res, err := mgr.ReadLog("cli-tailcap", ReadLogOptions{TailBytes: 500, MaxBytes: 100})
	if err != nil {
		t.Fatalf("ReadLog file tail+max_bytes: %v", err)
	}
	if len(res.Output) != 100 || !res.Truncated || res.Output != payload[len(payload)-100:] {
		t.Fatalf("expected exact 100-byte tail capped by max_bytes, got len=%d trunc=%v", len(res.Output), res.Truncated)
	}

	// Explicit MaxBytes also caps TailBytes on memBuf-backed logs.
	bt := &bgTask{
		info: BGTaskInfo{
			ID:      "bg-tailcap",
			Kind:    BGTaskKindShell,
			Project: "github.com/example/repo",
			Status:  BGStatusCompleted,
		},
		buf:    newLockedBuffer(1024, nil),
		doneCh: make(chan struct{}),
	}
	close(bt.doneCh)
	_, _ = bt.buf.Write([]byte(payload))
	mgr.mu.Lock()
	mgr.tasks[bt.info.ID] = bt
	mgr.mu.Unlock()

	memRes, err := mgr.ReadLog("bg-tailcap", ReadLogOptions{TailBytes: 500, MaxBytes: 100})
	if err != nil {
		t.Fatalf("ReadLog memBuf tail+max_bytes: %v", err)
	}
	if len(memRes.Output) != 100 || !memRes.Truncated || memRes.Output != payload[len(payload)-100:] {
		t.Fatalf("expected exact 100-byte memBuf tail capped by max_bytes, got len=%d trunc=%v", len(memRes.Output), memRes.Truncated)
	}
}

func TestReadLogSearchScanLimitBoundary(t *testing.T) {
	// Use scanLimit > 64 KiB bufio buffer to prove prefetch does not drop valid lines.
	const scanLimit int64 = 80 * 1024
	cfg, err := normalizeReadLogOptions(ReadLogOptions{Pattern: "BOUNDARY_HIT"})
	if err != nil {
		t.Fatalf("normalizeReadLogOptions: %v", err)
	}
	// Build exactly scanLimit bytes where the final line contains BOUNDARY_HIT.
	hitLine := "BOUNDARY_HIT\n"
	padLen := int(scanLimit) - len(hitLine)
	lineUnit := strings.Repeat("a", 1023) + "\n" // 1024 bytes
	var exactBuf bytes.Buffer
	for exactBuf.Len()+len(lineUnit) <= padLen {
		exactBuf.WriteString(lineUnit)
	}
	if rem := padLen - exactBuf.Len(); rem > 0 {
		exactBuf.WriteString(strings.Repeat("b", rem-1) + "\n")
	}
	exactBuf.WriteString(hitLine)
	if int64(exactBuf.Len()) != scanLimit {
		t.Fatalf("setup mismatch: got %d want %d", exactBuf.Len(), scanLimit)
	}

	resExact, err := searchLogReaderWithScanLimit(bytes.NewReader(exactBuf.Bytes()), cfg, &ReadLogResult{ID: "exact"}, scanLimit)
	if err != nil {
		t.Fatalf("searchLogReaderWithScanLimit exact: %v", err)
	}
	if resExact.Truncated || resExact.MatchCount != 1 {
		t.Fatalf("expected exact scanLimit fit with 1 match and Truncated=false, got %+v", resExact)
	}

	// Appending an extra line past scanLimit must keep the in-window match and set Truncated=true.
	overBytes := append(append([]byte(nil), exactBuf.Bytes()...), []byte("BOUNDARY_HIT_OVER\n")...)
	resOver, err := searchLogReaderWithScanLimit(bytes.NewReader(overBytes), cfg, &ReadLogResult{ID: "over"}, scanLimit)
	if err != nil {
		t.Fatalf("searchLogReaderWithScanLimit over: %v", err)
	}
	if !resOver.Truncated || resOver.MatchCount != 1 || resOver.Matches[0].Snippet != "BOUNDARY_HIT" {
		t.Fatalf("expected 1 in-window match with Truncated=true, got %+v", resOver)
	}
}

func TestReadLogOptionValidation(t *testing.T) {
	zero := 0
	highCtx := maxReadLogContextLines + 10
	cfg, err := normalizeReadLogOptions(ReadLogOptions{
		Pattern:      "ok",
		MaxMatches:   &zero,
		ContextLines: &highCtx,
	})
	if err != nil {
		t.Fatalf("normalizeReadLogOptions valid defaults/clamps: %v", err)
	}
	if cfg.maxMatches != defaultReadLogMatches {
		t.Fatalf("expected max_matches=0 to default to %d, got %d", defaultReadLogMatches, cfg.maxMatches)
	}
	if cfg.contextLines != maxReadLogContextLines {
		t.Fatalf("expected context_lines clamp to %d, got %d", maxReadLogContextLines, cfg.contextLines)
	}

	neg := -1
	invalidCases := []struct {
		name string
		opts ReadLogOptions
	}{
		{"negative offset", ReadLogOptions{Offset: -1}},
		{"negative tail", ReadLogOptions{TailBytes: -1}},
		{"offset and tail", ReadLogOptions{Offset: 10, TailBytes: 10}},
		{"pattern and offset", ReadLogOptions{Pattern: "a", Offset: 10}},
		{"pattern and tail", ReadLogOptions{Pattern: "a", TailBytes: 10}},
		{"invalid regex", ReadLogOptions{Pattern: "[unclosed"}},
		{"oversized pattern", ReadLogOptions{Pattern: strings.Repeat("a", maxReadLogPatternLen+1)}},
		{"negative context", ReadLogOptions{Pattern: "a", ContextLines: &neg}},
		{"negative max_matches", ReadLogOptions{Pattern: "a", MaxMatches: &neg}},
	}
	for _, tc := range invalidCases {
		if _, err := normalizeReadLogOptions(tc.opts); err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		}
	}
}

func TestRunBashTruncatedLogIDE2EReadLog(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("bash e2e test requires unix shell")
	}
	root := t.TempDir()
	repoDir := filepath.Join(root, "github.com", "example", "repo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	pv, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"github.com/example/repo"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	logDir := t.TempDir()
	out := security.NewOutputProcessor(logDir, 64, nil)
	mgr := NewManager(pv, taskrt.NewRouter(taskrt.ModeDirect, nil, ""), out, Limits{
		DefaultSyncTimeout: 10 * time.Second,
		MaxSyncTimeout:     15 * time.Second,
		MaxSyncTasks:       4,
		TaskLogRetention:   time.Hour,
	})

	res, err := mgr.RunBash(context.Background(), "github.com/example/repo", "github.com/example/repo",
		"printf 'BEGIN_MARKER\\n'; head -c 512 /dev/zero | tr '\\0' 'x'; printf '\\nEND_MARKER\\n'", 5*time.Second)
	if err != nil {
		t.Fatalf("RunBash: %v", err)
	}
	if !res.Truncated || res.LogID == "" || res.LogPath == "" {
		t.Fatalf("expected truncated RunBash with LogID and LogPath, got %+v", res)
	}

	readRes, err := mgr.ReadLog(res.LogID, ReadLogOptions{Pattern: "END_MARKER"})
	if err != nil {
		t.Fatalf("ReadLog(%q): %v", res.LogID, err)
	}
	if readRes.Source != "spilled_sync" || readRes.MatchCount != 1 || readRes.Matches[0].Snippet != "END_MARKER" {
		t.Fatalf("expected E2E spilled log match for END_MARKER, got %+v", readRes)
	}
}
