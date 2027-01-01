package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"testing"
	"time"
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
