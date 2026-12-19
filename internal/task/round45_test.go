package task

import (
	"reflect"
	"strings"
	"testing"
)

func TestInsertTeaLoginFlagBeforeTerminator(t *testing.T) {
	got := insertTeaLoginFlag([]string{"comment", "--repo", "owner/repo", "--", "42", "--repo=evil/repo"}, "gitea-prod")
	want := []string{"comment", "--repo", "owner/repo", "--login", "gitea-prod", "--", "42", "--repo=evil/repo"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("insertTeaLoginFlag with '--':\ngot:  %v\nwant: %v", got, want)
	}

	gotNoTerm := insertTeaLoginFlag([]string{"issues", "list", "--repo", "owner/repo"}, "gitea-prod")
	wantNoTerm := []string{"issues", "list", "--repo", "owner/repo", "--login", "gitea-prod"}
	if !reflect.DeepEqual(gotNoTerm, wantNoTerm) {
		t.Fatalf("insertTeaLoginFlag without '--':\ngot:  %v\nwant: %v", gotNoTerm, wantNoTerm)
	}
}

func TestGCBoundedWriterCapsOutput(t *testing.T) {
	w := &gcBoundedWriter{limit: 16}
	n, err := w.Write([]byte("0123456789abcdef"))
	if err != nil || n != 16 {
		t.Fatalf("first write: n=%d err=%v", n, err)
	}
	if w.truncated {
		t.Fatal("expected truncated=false at exact limit")
	}

	n, err = w.Write([]byte("EXTRA"))
	if err != nil || n != 5 {
		t.Fatalf("second write: n=%d err=%v", n, err)
	}
	if !w.truncated {
		t.Fatal("expected truncated=true after exceeding limit")
	}
	if got := w.buf.String(); got != "0123456789abcdef" {
		t.Fatalf("unexpected buffered content: %q", got)
	}

	w2 := &gcBoundedWriter{limit: 8}
	_, _ = w2.Write([]byte(strings.Repeat("x", 100)))
	if !w2.truncated || w2.buf.Len() != 8 {
		t.Fatalf("expected truncated=true len=8, got truncated=%v len=%d", w2.truncated, w2.buf.Len())
	}
}
