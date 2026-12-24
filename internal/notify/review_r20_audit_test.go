package notify

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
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
	done := make(chan struct{})
	defer close(done)

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		close(accepted)
		defer func() { _ = conn.Close() }()
		// Stall without sending an SMTP banner.
		<-done
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		select {
		case <-accepted:
			time.Sleep(40 * time.Millisecond)
			cancel()
		case <-done:
		}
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

func TestSendSMTPMessage_EHLOCancelSurfacesContextError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	ehloSeen := make(chan struct{})
	done := make(chan struct{})
	defer close(done)

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 localhost ESMTP\r\n"))
		reader := bufio.NewReader(conn)
		line, readErr := reader.ReadString('\n')
		if readErr == nil && strings.HasPrefix(strings.ToUpper(line), "EHLO") {
			close(ehloSeen)
		}
		// Stall after receiving EHLO without replying.
		<-done
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	go func() {
		select {
		case <-ehloSeen:
			cancel()
		case <-done:
		}
	}()

	err = sendSMTPMessage(ctx, ln.Addr().String(), "127.0.0.1", nil, "bot@example.com", []string{"ops@example.com"}, []byte("Subject: test\r\n\r\nhi"), false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during EHLO, got err=%v", err)
	}
	if !strings.Contains(err.Error(), "smtp EHLO") {
		t.Fatalf("expected error to be attributed to smtp EHLO, got %v", err)
	}
}
