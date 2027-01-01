package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStreamableHTTPReadOnlyCallReusesIdleConnection(t *testing.T) {
	if defaultMCPStreamKeepAlive <= 0 || defaultMCPStreamKeepAlive >= 20*time.Second {
		t.Fatalf("defaultMCPStreamKeepAlive = %v, want (0, 20s)", defaultMCPStreamKeepAlive)
	}

	deps := newTestDeps(t, true)
	handler, err := mustNewTestHTTPHandler(t, deps)
	if err != nil {
		t.Fatalf("NewHTTPHandler: %v", err)
	}
	srv := httptest.NewServer(handler)
	defer srv.Close()

	tr := &http.Transport{
		MaxIdleConns:        2,
		MaxIdleConnsPerHost: 2,
		IdleConnTimeout:     30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	callListWorkspaces := func(id int) (reused bool) {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "list_workspaces",
				"arguments": map[string]any{},
			},
		})
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		}
		start := time.Now()
		resp, err := client.Do(req.WithContext(httptrace.WithClientTrace(req.Context(), trace)))
		if err != nil {
			t.Fatalf("call %d failed: %v", id, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("call %d status = %d, body = %s", id, resp.StatusCode, string(body))
		}
		if !strings.Contains(string(body), "ws_") {
			t.Fatalf("call %d unexpected body: %s", id, string(body))
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("call %d took %v, expected fast read-only response", id, elapsed)
		}
		return reused
	}

	if reused := callListWorkspaces(1); reused {
		t.Fatalf("first MCP call unexpectedly reused connection")
	}
	// Idle pause between read-only MCP tool calls must cleanly reuse the pooled connection.
	time.Sleep(100 * time.Millisecond)
	if reused := callListWorkspaces(2); !reused {
		t.Fatalf("second MCP call after idle pause did not reuse pooled connection")
	}
}

func TestStreamableHTTPStreamKeepAliveAndCancellation(t *testing.T) {
	type blockArgs struct{}

	t.Run("emits_sse_keepalive_during_blocked_call", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})

		mcpSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "test-server", Version: "0.1.0"}, nil)
		sdkmcp.AddTool(mcpSrv, &sdkmcp.Tool{Name: "slow_block", Description: "blocks until released"}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ blockArgs) (*sdkmcp.CallToolResult, any, error) {
			close(started)
			select {
			case <-release:
				return &sdkmcp.CallToolResult{Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: "done"}}}, nil, nil
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			}
		})

		ts := httptest.NewServer(newStreamableMCPHandlerWithKeepAlive(mcpSrv, 40*time.Millisecond))
		defer ts.Close()

		payload := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow_block","arguments":{}}}`)
		req, err := http.NewRequest(http.MethodPost, ts.URL, bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")

		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("client.Do: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for slow_block tool to start")
		}

		reader := bufio.NewReader(resp.Body)
		keepAliveSeen := make(chan bool, 1)
		go func() {
			for {
				line, readErr := reader.ReadString('\n')
				if strings.HasPrefix(line, ":") {
					keepAliveSeen <- true
					return
				}
				if readErr != nil {
					keepAliveSeen <- false
					return
				}
			}
		}()

		select {
		case ok := <-keepAliveSeen:
			if !ok {
				close(release)
				t.Fatal("stream closed before SSE keepalive comment was observed")
			}
		case <-time.After(2 * time.Second):
			close(release)
			t.Fatal("timed out waiting for SSE keepalive frame")
		}

		close(release)
		rest, _ := io.ReadAll(reader)
		if !strings.Contains(string(rest), "done") {
			t.Fatalf("expected final tool result after keepalive, got: %s", string(rest))
		}
	})

	t.Run("propagates_request_cancellation", func(t *testing.T) {
		started := make(chan struct{})
		canceled := make(chan struct{})
		unblock := make(chan struct{})

		mcpSrv := sdkmcp.NewServer(&sdkmcp.Implementation{Name: "test-server", Version: "0.1.0"}, nil)
		sdkmcp.AddTool(mcpSrv, &sdkmcp.Tool{Name: "slow_block", Description: "blocks until canceled"}, func(ctx context.Context, _ *sdkmcp.CallToolRequest, _ blockArgs) (*sdkmcp.CallToolResult, any, error) {
			close(started)
			select {
			case <-ctx.Done():
				close(canceled)
			case <-unblock:
			}
			return nil, nil, ctx.Err()
		})

		ts := httptest.NewServer(newStreamableMCPHandlerWithKeepAlive(mcpSrv, 50*time.Millisecond))
		defer ts.Close()

		connCtx, connCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer connCancel()
		client := sdkmcp.NewClient(&sdkmcp.Implementation{Name: "test-client", Version: "0.1.0"}, nil)
		session, err := client.Connect(connCtx, &sdkmcp.StreamableClientTransport{
			Endpoint:             ts.URL,
			HTTPClient:           ts.Client(),
			DisableStandaloneSSE: true,
		}, nil)
		if err != nil {
			t.Fatalf("client.Connect: %v", err)
		}
		defer func() { _ = session.Close() }()
		// Register unblock cleanup last so LIFO releases any stuck handler before session/server teardown.
		defer close(unblock)

		callCtx, cancel := context.WithCancel(context.Background())
		go func() {
			_, _ = session.CallTool(callCtx, &sdkmcp.CallToolParams{Name: "slow_block", Arguments: map[string]any{}})
		}()

		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for slow_block tool to start")
		}

		cancel()
		select {
		case <-canceled:
		case <-time.After(2 * time.Second):
			t.Fatal("server-side tool context was not canceled after HTTP request cancellation")
		}
	})
}
