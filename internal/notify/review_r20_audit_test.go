package notify

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestSendSMTPMessage_AbortsInFlightOnContextCancel_R20(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	accepted := make(chan struct{})
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		close(accepted)
		defer func() { _ = conn.Close() }()
		// Stall without sending an SMTP banner.
		<-time.After(15 * time.Second)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		<-accepted
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	err = sendSMTPMessage(ctx, ln.Addr().String(), "127.0.0.1", nil, "bot@example.com", []string{"ops@example.com"}, []byte("Subject: test\r\n\r\nhi"), false)
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from stalled SMTP session, got err=%v (elapsed=%v)", err, elapsed)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected sendSMTPMessage to abort immediately on ctx cancel, took %v", elapsed)
	}
}
