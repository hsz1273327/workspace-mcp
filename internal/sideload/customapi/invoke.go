package customapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"math/big"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/httpx"
)

// StopAccepting seals the module against new Invoke calls (Shutdown Phase 1).
func (m *Module) StopAccepting() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.stopping = true
	m.mu.Unlock()
}

// CancelActive seals the module and cancels all in-flight outbound HTTP calls (Shutdown Phase 2).
func (m *Module) CancelActive() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.stopping = true
	cancel := m.moduleCancel
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// Close stops accepting new calls, cancels any remaining active calls, and waits
// for in-flight invocations to finish, bounded by ctx.
func (m *Module) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	defer m.closeIdleConnections()
	if ctx == nil {
		ctx = context.Background()
	}
	m.CancelActive()

	m.mu.Lock()
	if m.inFlight == 0 {
		m.mu.Unlock()
		return nil
	}
	ch := m.inFlightCh
	if ch == nil {
		ch = make(chan struct{})
		m.inFlightCh = ch
	}
	m.mu.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		select {
		case <-ch:
			return nil
		default:
			return ctx.Err()
		}
	}
}

func (m *Module) closeIdleConnections() {
	for _, t := range m.tools {
		if t != nil && t.client != nil {
			t.client.CloseIdleConnections()
		}
	}
}

func (m *Module) enterInFlight() (func(), error) {
	m.mu.Lock()
	//Why: Check stopping and increment inFlight atomically under m.mu so StopAccepting
	// and Close cannot race with a newly entering invocation.
	if m.stopping {
		m.mu.Unlock()
		return nil, errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	m.inFlight++
	m.mu.Unlock()

	return func() {
		m.mu.Lock()
		m.inFlight--
		if m.inFlight == 0 && m.inFlightCh != nil {
			close(m.inFlightCh)
			m.inFlightCh = nil
		}
		m.mu.Unlock()
	}, nil
}

// Invoke validates input against compiled endpoint schemas, acquires global and
// per-tool concurrency slots, executes the hardened outbound HTTP call, and
// encodes any received upstream response (including 4xx/5xx) as structured output.
func (m *Module) Invoke(ctx context.Context, toolName string, in InvokeInput) (*InvokeOutput, error) {
	if m == nil {
		return nil, errcode.New(errcode.InvalidParams, "custom API module is not initialized")
	}
	leave, err := m.enterInFlight()
	if err != nil {
		return nil, err
	}
	defer leave()

	tool, ok := m.toolByName[toolName]
	if !ok {
		return nil, errcode.Newf(errcode.InvalidParams, "unknown custom API tool %q", toolName)
	}
	ep, err := resolveEndpoint(tool, in.Endpoint)
	if err != nil {
		return nil, err
	}
	if (ep.method == http.MethodGet || ep.method == http.MethodHead) && in.Body != nil {
		return nil, errcode.Newf(errcode.InvalidParams, "%s request must not include a body", ep.method)
	}

	if err := validateEndpointInput(ep, in); err != nil {
		return nil, err
	}
	queryVals, err := encodeQueryValues(in.Query)
	if err != nil {
		return nil, err
	}
	bodyBytes, contentType, err := marshalRequestBody(in.Body, tool.maxRequestBytes)
	if err != nil {
		return nil, err
	}

	if m.acquireSyncSlot != nil {
		releaseSync, slotErr := m.acquireSyncSlot()
		if slotErr != nil {
			return nil, slotErr
		}
		defer releaseSync()
	}
	//Why: Enforce per-tool max_concurrent non-blockingly after global sync slot acquisition
	// so a slow upstream service cannot monopolize the global sync budget.
	select {
	case tool.sem <- struct{}{}:
		defer func() { <-tool.sem }()
	default:
		return nil, errcode.Newf(errcode.QueueFull, "custom API tool %q reached max_concurrent limit (%d)", tool.name, cap(tool.sem))
	}

	resp, err := tool.client.Do(ctx, m.moduleCtx, httpx.Request{
		Method:       ep.method,
		EndpointPath: ep.path,
		PathParams:   in.PathParams,
		Query:        queryVals,
		Headers:      ep.headers,
		HeadersEnv:   ep.headersEnv,
		Body:         bodyBytes,
		ContentType:  contentType,
	})
	if err != nil {
		return nil, err
	}
	return encodeInvokeOutput(resp), nil
}

func resolveEndpoint(tool *compiledTool, requested string) (*compiledEndpoint, error) {
	name := strings.TrimSpace(requested)
	if name == "" {
		if len(tool.endpointOrder) == 1 {
			return tool.endpoints[tool.endpointOrder[0]], nil
		}
		return nil, errcode.Newf(errcode.InvalidParams, "endpoint is required for tool %q (available: %s)", tool.name, strings.Join(tool.endpointOrder, ", "))
	}
	ep, ok := tool.endpoints[name]
	if !ok {
		return nil, errcode.Newf(errcode.InvalidParams, "unknown endpoint %q for tool %q (available: %s)", name, tool.name, strings.Join(tool.endpointOrder, ", "))
	}
	return ep, nil
}

func validateEndpointInput(ep *compiledEndpoint, in InvokeInput) error {
	if ep.pathSchema != nil {
		pathObj := make(map[string]any, len(in.PathParams))
		for k, v := range in.PathParams {
			pathObj[k] = v
		}
		if err := ep.pathSchema.Validate(pathObj); err != nil {
			return errcode.Wrap(errcode.InvalidParams, "path_params failed schema validation", err)
		}
	}
	if ep.querySchema != nil {
		queryObj, err := normalizeForSchema(in.Query)
		if err != nil {
			return errcode.Wrap(errcode.InvalidParams, "query contains invalid numeric value", err)
		}
		if queryObj == nil {
			queryObj = map[string]any{}
		}
		if err := ep.querySchema.Validate(queryObj); err != nil {
			return errcode.Wrap(errcode.InvalidParams, "query failed schema validation", err)
		}
	}
	if ep.bodySchema != nil {
		bodyObj, err := normalizeForSchema(in.Body)
		if err != nil {
			return errcode.Wrap(errcode.InvalidParams, "body contains invalid numeric value", err)
		}
		if err := ep.bodySchema.Validate(bodyObj); err != nil {
			return errcode.Wrap(errcode.InvalidParams, "body failed schema validation", err)
		}
	}
	return nil
}

// normalizeForSchema converts json.Number values into lossless int64/float64
// values recursively for JSON Schema validation while leaving the original
// payload untouched for lossless outbound JSON marshaling. Numbers that cannot
// be represented without precision loss fail closed instead of rounding or
// falling back to string.
func normalizeForSchema(v any) (any, error) {
	switch x := v.(type) {
	case json.Number:
		raw := strings.TrimSpace(string(x))
		r, ok := new(big.Rat).SetString(raw)
		if !ok {
			return nil, errcode.Newf(errcode.InvalidParams, "invalid JSON number %q", raw)
		}
		if r.IsInt() && r.Num().IsInt64() {
			return r.Num().Int64(), nil
		}
		f, _ := r.Float64()
		if math.IsInf(f, 0) || math.IsNaN(f) {
			return nil, errcode.Newf(errcode.InvalidParams, "JSON number %q exceeds float64 range", raw)
		}
		// Verify the float64 value round-trips to the exact same rational value
		// so high-precision numbers are not silently rounded before schema checks.
		rt, ok := new(big.Rat).SetString(strconv.FormatFloat(f, 'g', -1, 64))
		if !ok || rt.Cmp(r) != 0 {
			return nil, errcode.Newf(errcode.InvalidParams, "JSON number %q cannot be represented without precision loss", raw)
		}
		return f, nil
	case map[string]any:
		if x == nil {
			return nil, nil
		}
		out := make(map[string]any, len(x))
		for k, val := range x {
			norm, err := normalizeForSchema(val)
			if err != nil {
				return nil, err
			}
			out[k] = norm
		}
		return out, nil
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			norm, err := normalizeForSchema(val)
			if err != nil {
				return nil, err
			}
			out[i] = norm
		}
		return out, nil
	default:
		return v, nil
	}
}

func encodeQueryValues(query map[string]any) (url.Values, error) {
	if len(query) == 0 {
		return nil, nil
	}
	vals := make(url.Values, len(query))
	for k, raw := range query {
		if raw == nil {
			continue
		}
		switch v := raw.(type) {
		case []any:
			for _, elem := range v {
				s, err := scalarToQueryString(k, elem)
				if err != nil {
					return nil, err
				}
				vals.Add(k, s)
			}
		case []string:
			for _, elem := range v {
				vals.Add(k, elem)
			}
		default:
			s, err := scalarToQueryString(k, raw)
			if err != nil {
				return nil, err
			}
			vals.Set(k, s)
		}
	}
	return vals, nil
}

func scalarToQueryString(key string, v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case bool:
		return strconv.FormatBool(x), nil
	case json.Number:
		return x.String(), nil
	case int:
		return strconv.Itoa(x), nil
	case int64:
		return strconv.FormatInt(x, 10), nil
	case uint64:
		return strconv.FormatUint(x, 10), nil
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64), nil
	default:
		return "", errcode.Newf(errcode.InvalidParams, "query parameter %q must be a scalar or array of scalars", key)
	}
}

func marshalRequestBody(body any, maxBytes int64) ([]byte, string, error) {
	if body == nil {
		return nil, "", nil
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, "", errcode.Wrap(errcode.InvalidParams, "failed to encode request body as JSON", err)
	}
	if maxBytes > 0 && int64(len(raw)) > maxBytes {
		return nil, "", errcode.Newf(errcode.InvalidParams, "request body exceeds limit of %d bytes", maxBytes)
	}
	return raw, "application/json", nil
}

func encodeInvokeOutput(resp *httpx.Response) *InvokeOutput {
	out := &InvokeOutput{
		StatusCode:  resp.StatusCode,
		ContentType: resp.ContentType,
	}
	mediaType := ""
	if resp.ContentType != "" {
		if mt, _, err := mime.ParseMediaType(resp.ContentType); err == nil {
			mediaType = strings.ToLower(strings.TrimSpace(mt))
		}
	}

	if mediaType == "application/json" || strings.HasSuffix(mediaType, "+json") {
		trimmed := bytes.TrimSpace(resp.Body)
		if len(trimmed) == 0 {
			out.Encoding = "text"
			out.Body = ""
			return out
		}
		if parsed, ok := decodeSingleJSON(trimmed); ok {
			out.Encoding = "json"
			out.Body = parsed
			return out
		}
	}

	if isTextMediaType(mediaType) && utf8.Valid(resp.Body) {
		out.Encoding = "text"
		out.Body = string(resp.Body)
		return out
	}

	out.Encoding = "base64"
	out.Body = base64.StdEncoding.EncodeToString(resp.Body)
	return out
}

func decodeSingleJSON(raw []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, false
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, false
	}
	return val, true
}

func isTextMediaType(mediaType string) bool {
	if mediaType == "" {
		return true
	}
	if strings.HasPrefix(mediaType, "text/") {
		return true
	}
	switch mediaType {
	case "application/xml", "application/javascript", "application/x-www-form-urlencoded", "application/json":
		return true
	}
	return strings.HasSuffix(mediaType, "+xml") || strings.HasSuffix(mediaType, "+json")
}
