package preview

import (
	"bufio"
	"strings"
	"testing"
)

func TestRound27ReadRESPLineRejectsOversizedLine(t *testing.T) {
	oversized := strings.Repeat("A", maxRESPLineBytes+1024)
	r := bufio.NewReaderSize(strings.NewReader(oversized), 4096)
	_, err := readRESPLine(r)
	if err == nil || !strings.Contains(err.Error(), "safety cap") {
		t.Fatalf("expected safety cap error on oversized RESP line, got %v", err)
	}
}

func TestRound27ReadRESPReplyEnforcesCustomBulkCap(t *testing.T) {
	payload := "$1024\r\n" + strings.Repeat("x", 1024) + "\r\n"
	r := bufio.NewReader(strings.NewReader(payload))
	_, _, err := readRESPReplyWithCap(r, 512)
	if err == nil || !strings.Contains(err.Error(), "exceeds safety cap 512") {
		t.Fatalf("expected custom bulk cap error, got %v", err)
	}

	rOK := bufio.NewReader(strings.NewReader(payload))
	got, ok, err := readRESPReplyWithCap(rOK, 2048)
	if err != nil || !ok || len(got) != 1024 {
		t.Fatalf("expected valid reply within custom cap, got len=%d ok=%v err=%v", len(got), ok, err)
	}
}
