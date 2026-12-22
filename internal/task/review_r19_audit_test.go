package task

import (
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"
)

func TestTruncateUTF8_SmallMaxBytesPreservesRuneBoundary_R19(t *testing.T) {
	input := "你好世界hello"
	for maxBytes := 1; maxBytes <= len(input)+2; maxBytes++ {
		got := truncateUTF8(input, maxBytes)
		if !utf8.ValidString(got) {
			t.Fatalf("truncateUTF8(%q, %d) produced invalid UTF-8: %q", input, maxBytes, got)
		}
		if len(got) > maxBytes {
			t.Fatalf("truncateUTF8(%q, %d) exceeded maxBytes: len=%d got=%q", input, maxBytes, len(got), got)
		}
	}
}

func TestAbortUnregisteredBGTask_FlushesRedactorAndBuffer_R19(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "aborted.log")
	lf, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log file: %v", err)
	}

	flushed := false
	completed := false
	buf := newLockedBuffer(1024, lf)
	bt := &bgTask{
		info:    BGTaskInfo{LogPath: logPath},
		buf:     buf,
		logFile: lf,
		flushFn: func() {
			flushed = true
			_, _ = buf.Write([]byte("final-tail"))
		},
		onComplete: func(status BGStatus) {
			completed = true
			if !flushed {
				t.Errorf("expected flushFn to run before onComplete")
			}
		},
	}
	abortUnregisteredBGTask(bt)
	if !flushed || !completed {
		t.Fatalf("expected flushed=true and completed=true, got flushed=%v completed=%v", flushed, completed)
	}
}
