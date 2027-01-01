package notify

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestWebhookNotifierRedactsEchoedBearerAndHMACSecrets(t *testing.T) {
	const bearer = "super-secret-bearer-token-99999"
	const hmacKey = "super-secret-hmac-key-88888"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("echo auth=" + r.Header.Get("Authorization") + " hmac=" + hmacKey))
	}))
	defer srv.Close()

	n := &WebhookNotifier{
		targetURL:   srv.URL,
		bearerToken: bearer,
		hmacSecret:  []byte(hmacKey),
		timeout:     5 * time.Second,
		client:      srv.Client(),
	}

	err := n.NotifyTaskCompleted(context.Background(), TaskCompletionEvent{
		TaskID:  "bg-1",
		Project: "github.com/acme/repo",
		Status:  "completed",
	})
	if err == nil {
		t.Fatal("expected HTTP 502 error")
	}
	if strings.Contains(err.Error(), bearer) {
		t.Fatalf("bearer token leaked in webhook error: %v", err)
	}
	if strings.Contains(err.Error(), hmacKey) {
		t.Fatalf("hmac secret leaked in webhook error: %v", err)
	}
	if !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] marker in webhook error, got: %v", err)
	}
}

func TestSendSMTPMessageRefusesPlaintextWithoutSTARTTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte("220 localhost ESMTP\r\n"))
		reader := bufio.NewReader(conn)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			if strings.HasPrefix(upper, "EHLO") {
				_, _ = conn.Write([]byte("250-localhost\r\n250 SIZE 10240000\r\n"))
			} else if strings.HasPrefix(upper, "QUIT") {
				_, _ = conn.Write([]byte("221 Bye\r\n"))
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = sendSMTPMessage(ctx, ln.Addr().String(), "127.0.0.1", nil, "bot@example.com", []string{"ops@example.com"}, []byte("Subject: test\r\n\r\nhi"), false)
	if err == nil || !strings.Contains(err.Error(), "does not advertise STARTTLS; refusing plaintext delivery") {
		t.Fatalf("expected STARTTLS refusal error, got %v", err)
	}
}
