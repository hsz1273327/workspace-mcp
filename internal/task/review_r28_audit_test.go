package task

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdvanceLiveSummaryOversizedLineMonotonicProgress(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "huge.log")

	// Write a >32 MiB single line with no newline so delta > maxSummaryScanBytes
	// and the tail window contains hasNL == false.
	f, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	chunk := bytes.Repeat([]byte("A"), 1024*1024)
	for i := 0; i < 33; i++ {
		if _, err := f.Write(chunk); err != nil {
			_ = f.Close()
			t.Fatalf("write chunk %d: %v", i, err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close log: %v", err)
	}

	bt := &bgTask{}
	rf, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("open log: %v", err)
	}
	_, ok := advanceLiveSummaryFromFile(bt, rf, logPath, true)
	_ = rf.Close()
	if !ok {
		t.Fatalf("expected fileReadOK=true")
	}
	if bt.liveSummary == nil {
		t.Fatalf("expected liveSummary initialized")
	}
	firstSize := int64(33 * 1024 * 1024)
	if bt.liveSummary.logOffset != firstSize {
		t.Fatalf("expected logOffset to advance to EOF (%d), got %d", firstSize, bt.liveSummary.logOffset)
	}
	if !bt.liveSummary.skipUntilNL {
		t.Fatalf("expected skipUntilNL=true after newline-free oversized tail")
	}

	// Append remainder of oversized line, a newline, and a valid JSONL session event.
	af, err := os.OpenFile(logPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("reopen log for append: %v", err)
	}
	tailEvent := "TAIL_REMAINDER\n{\"type\":\"session\",\"id\":\"sess-r28\"}\n"
	if _, err := af.WriteString(tailEvent); err != nil {
		_ = af.Close()
		t.Fatalf("append tail event: %v", err)
	}
	_ = af.Close()

	rf2, err := os.Open(logPath)
	if err != nil {
		t.Fatalf("reopen log for read: %v", err)
	}
	rendered, ok := advanceLiveSummaryFromFile(bt, rf2, logPath, false)
	_ = rf2.Close()
	if !ok {
		t.Fatalf("expected second poll fileReadOK=true")
	}
	if bt.liveSummary.skipUntilNL {
		t.Fatalf("expected skipUntilNL=false after newline encountered")
	}
	if !strings.Contains(rendered, "sess-r28") {
		t.Fatalf("expected subsequent JSONL event after oversized line to be parsed, got:\n%s", rendered)
	}
}

func TestGitWorkflowDiffRejectsHeadRefWithoutBaseRef(t *testing.T) {
	_, err := buildGitInspectArgs("diff", t.TempDir(), GitWorkflowRequest{
		Action:  "diff",
		HeadRef: "HEAD",
	})
	if err == nil || !strings.Contains(err.Error(), "head_ref requires base_ref") {
		t.Fatalf("expected explicit head_ref requires base_ref error, got %v", err)
	}
}
