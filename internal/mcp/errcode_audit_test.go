package mcp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func TestErrcodeToolResultNeverLeaksRawCause(t *testing.T) {
	cases := []struct {
		name     string
		in       *errcode.Error
		wantCode errcode.Code
		wantMsg  string
	}{
		{
			name:     "empty_message_with_secret_cause",
			in:       errcode.Wrap(errcode.ExecFailed, "", errors.New("secret-token=super-sensitive")),
			wantCode: errcode.ExecFailed,
			wantMsg:  string(errcode.ExecFailed),
		},
		{
			name:     "omitted_code_and_message_with_secret_cause",
			in:       &errcode.Error{Cause: errors.New("secret-token=super-sensitive")},
			wantCode: errcode.ExecFailed,
			wantMsg:  string(errcode.ExecFailed),
		},
		{
			name:     "nil_error",
			in:       nil,
			wantCode: errcode.ExecFailed,
			wantMsg:  "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := errcodeToolResult(tc.in)
			if err != nil {
				t.Fatalf("errcodeToolResult: %v", err)
			}
			if !res.IsError {
				t.Fatalf("expected IsError=true")
			}
			if len(res.Content) != 1 {
				t.Fatalf("expected 1 content item, got %d", len(res.Content))
			}
			tcContent, ok := res.Content[0].(*sdkmcp.TextContent)
			if !ok {
				t.Fatalf("expected *TextContent, got %T", res.Content[0])
			}
			if strings.Contains(tcContent.Text, "secret-token") {
				t.Fatalf("raw cause leaked in MCP payload: %s", tcContent.Text)
			}
			var payload struct {
				ErrorCode errcode.Code `json:"error_code"`
				Message   string       `json:"message"`
			}
			if err := json.Unmarshal([]byte(tcContent.Text), &payload); err != nil {
				t.Fatalf("unmarshal payload: %v", err)
			}
			if payload.ErrorCode != tc.wantCode || payload.Message != tc.wantMsg {
				t.Fatalf("got (%q, %q), want (%q, %q)", payload.ErrorCode, payload.Message, tc.wantCode, tc.wantMsg)
			}
		})
	}
}

func TestClassifyErrCodeExhaustiveOverAllCodes(t *testing.T) {
	for _, code := range errcode.All() {
		cat, reason, ok := classifyErrCode(code)
		if !ok || cat == "" || reason == "" {
			t.Fatalf("classifyErrCode(%q) = (%q, %q, %v); want classified", code, cat, reason, ok)
		}
	}

	explicit := []struct {
		code     errcode.Code
		wantKind string
	}{
		{errcode.PolicyBlocked, auditErrorPolicyBlocked},
		{errcode.UpstreamError, auditErrorUpstream},
		{errcode.InvalidParams, auditErrorInvalidInput},
		{errcode.RepoBusy, auditErrorConflictBusy},
		{errcode.ExecTimeout, auditErrorTimeout},
		{errcode.IsolationUnavailable, auditErrorPolicyBlocked},
		{errcode.ExecFailed, auditErrorInternal},
	}
	for _, tc := range explicit {
		kind, summary, ok := classifyErrCode(tc.code)
		wantSummary := "errcode:" + string(tc.code)
		if !ok || kind != tc.wantKind || summary != wantSummary {
			t.Fatalf("classifyErrCode(%q) = (%q, %q, %v); want (%q, %q, true)", tc.code, kind, summary, ok, tc.wantKind, wantSummary)
		}
	}
}
