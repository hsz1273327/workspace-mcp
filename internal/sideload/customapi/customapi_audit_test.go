package customapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
)

func TestNormalizeForSchemaRejectsLossyAndOverflowJSONNumbers(t *testing.T) {
	// Valid exact int64 and decimal-round-tripping float64 values must pass.
	for _, raw := range []string{"0", "42", "-9007199254740993", "9007199254740993", "0.1", "19.99", "-0.0001"} {
		got, err := normalizeForSchema(json.Number(raw))
		if err != nil {
			t.Fatalf("normalizeForSchema(%q) unexpected error: %v", raw, err)
		}
		if _, isStr := got.(string); isStr {
			t.Fatalf("normalizeForSchema(%q) unexpectedly produced string %v", raw, got)
		}
	}

	// Overflow, underflow, precision-loss, and non-numeric strings must fail closed.
	for _, raw := range []string{
		"1e1000",
		"1e-400",
		"1.0000000000000001",
		"9223372036854775809",
		"not-a-number",
	} {
		if got, err := normalizeForSchema(json.Number(raw)); err == nil {
			t.Fatalf("normalizeForSchema(%q) = %#v, want error", raw, got)
		}
	}

	// End-to-end: 1e1000 must NEVER pass a {"type":"string"} body schema.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	mod, err := NewModule(Options{
		Tools: []config.CustomAPIToolConfig{{
			ToolName: "numcheck",
			URL:      srv.URL,
			Endpoints: []config.CustomAPIEndpointConfig{{
				Name:       "submit",
				Method:     "POST",
				Path:       "/submit",
				BodySchema: json.RawMessage(`{"type":"object","properties":{"v":{"type":"string"}},"required":["v"]}`),
			}},
		}},
	})
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	defer func() { _ = mod.Close(context.Background()) }()

	_, err = mod.Invoke(context.Background(), "numcheck", InvokeInput{
		Endpoint: "submit",
		Body:     map[string]any{"v": json.Number("1e1000")},
	})
	if err == nil {
		t.Fatal("expected Invoke to reject json.Number(1e1000) against string schema")
	}
	if code, ok := errcode.CodeOf(err); !ok || code != errcode.InvalidParams {
		t.Fatalf("error code = (%q, %v), want (%q, true) (err=%v)", code, ok, errcode.InvalidParams, err)
	}
}

func TestNewModuleValidatesEndpointPathAndHeadersAtCompileTime(t *testing.T) {
	cases := []struct {
		name string
		ep   config.CustomAPIEndpointConfig
	}{
		{
			name: "traversal_path",
			ep: config.CustomAPIEndpointConfig{
				Name:   "bad",
				Method: "GET",
				Path:   "/v1/../secret",
			},
		},
		{
			name: "trailing_slash_path",
			ep: config.CustomAPIEndpointConfig{
				Name:   "bad",
				Method: "GET",
				Path:   "/v1/items/",
			},
		},
		{
			name: "disallowed_static_header",
			ep: config.CustomAPIEndpointConfig{
				Name:    "bad",
				Method:  "GET",
				Path:    "/v1/items",
				Headers: map[string]string{"Authorization": "Bearer leak"},
			},
		},
		{
			name: "crlf_static_header_value",
			ep: config.CustomAPIEndpointConfig{
				Name:    "bad",
				Method:  "GET",
				Path:    "/v1/items",
				Headers: map[string]string{"X-Custom": "ok\r\nEvil: 1"},
			},
		},
		{
			name: "header_collision_between_static_and_secret",
			ep: config.CustomAPIEndpointConfig{
				Name:       "bad",
				Method:     "GET",
				Path:       "/v1/items",
				Headers:    map[string]string{"X-Api-Key": "plain"},
				HeadersEnv: map[string]string{"x-api-key": "API_KEY"},
			},
		},
		{
			name: "empty_secret_env_name",
			ep: config.CustomAPIEndpointConfig{
				Name:       "bad",
				Method:     "GET",
				Path:       "/v1/items",
				HeadersEnv: map[string]string{"Authorization": "   "},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewModule(Options{
				Tools: []config.CustomAPIToolConfig{{
					ToolName:  "compile_check",
					URL:       "http://127.0.0.1:18080",
					Endpoints: []config.CustomAPIEndpointConfig{tc.ep},
				}},
			})
			if err == nil {
				t.Fatalf("NewModule unexpectedly accepted %s", tc.name)
			}
		})
	}
}
