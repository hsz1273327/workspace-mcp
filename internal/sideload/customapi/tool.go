package customapi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/schema"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/httpx"
)

// Options configures a compiled customapi.Module.
type Options struct {
	Tools           []config.CustomAPIToolConfig
	AcquireSyncSlot func() (func(), error)
	EnvLookup       func(string) (string, bool)
	ResolveIPs      func(ctx context.Context, host string) ([]netip.Addr, error)
}

// InvokeInput is the MCP wire input for a custom HTTP API tool call.
type InvokeInput struct {
	Endpoint   string            `json:"endpoint,omitempty"`
	PathParams map[string]string `json:"path_params,omitempty"`
	Query      map[string]any    `json:"query,omitempty"`
	Body       any               `json:"body,omitempty"`
}

// InvokeOutput is the structured MCP wire output returned for every received
// upstream HTTP response (including 4xx/5xx status codes).
type InvokeOutput struct {
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	Encoding    string `json:"encoding"`
	Body        any    `json:"body"`
}

// EndpointMeta exposes read-only metadata for MCP tool registration.
type EndpointMeta struct {
	Name           string
	Method         string
	Path           string
	ReadOnly       bool
	ResponseSchema json.RawMessage
}

// ToolMeta exposes read-only metadata for registering a compiled custom API tool.
type ToolMeta struct {
	Name        string
	Description string
	AllReadOnly bool
	Endpoints   []EndpointMeta
}

type compiledEndpoint struct {
	name           string
	path           string
	method         string
	headers        map[string]string
	headersEnv     map[string]string
	readOnly       bool
	pathSchema     *schema.CompiledSchema
	querySchema    *schema.CompiledSchema
	bodySchema     *schema.CompiledSchema
	responseSchema *schema.CompiledSchema
	rawRespSchema  json.RawMessage
}

type compiledTool struct {
	name            string
	description     string
	allReadOnly     bool
	maxRequestBytes int64
	client          *httpx.Client
	endpoints       map[string]*compiledEndpoint
	endpointOrder   []string
	sem             chan struct{}
}

// Module owns the compiled custom HTTP API tools, per-tool concurrency semaphores,
// and shutdown lifecycle coordination.
type Module struct {
	tools           []*compiledTool
	toolByName      map[string]*compiledTool
	acquireSyncSlot func() (func(), error)

	moduleCtx    context.Context
	moduleCancel context.CancelFunc

	mu         sync.Mutex
	stopping   bool
	inFlight   int
	inFlightCh chan struct{}
}

// NewModule validates, compiles schemas for, and initializes all enabled
// CustomAPIToolConfig entries.
func NewModule(opts Options) (*Module, error) {
	tools := make([]*compiledTool, 0, len(opts.Tools))
	byName := make(map[string]*compiledTool, len(opts.Tools))

	for _, cfg := range opts.Tools {
		if !cfg.IsEnabled() {
			continue
		}
		ct, err := compileTool(cfg, opts.EnvLookup, opts.ResolveIPs)
		if err != nil {
			return nil, err
		}
		if _, dup := byName[ct.name]; dup {
			return nil, errcode.Newf(errcode.InvalidParams, "duplicate custom API tool %q", ct.name)
		}
		tools = append(tools, ct)
		byName[ct.name] = ct
	}

	modCtx, cancel := context.WithCancel(context.Background())
	return &Module{
		tools:           tools,
		toolByName:      byName,
		acquireSyncSlot: opts.AcquireSyncSlot,
		moduleCtx:       modCtx,
		moduleCancel:    cancel,
	}, nil
}

func compileTool(cfg config.CustomAPIToolConfig, envLookup func(string) (string, bool), resolveIPs func(context.Context, string) ([]netip.Addr, error)) (*compiledTool, error) {
	name := strings.TrimSpace(cfg.ToolName)
	if name == "" {
		return nil, errcode.New(errcode.InvalidParams, "custom API tool_name is required")
	}
	if len(cfg.Endpoints) == 0 {
		return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q has no endpoints", name)
	}
	client, err := httpx.NewClient(httpx.ClientConfig{
		BaseURL:          cfg.URL,
		Timeout:          cfg.Timeout.Duration,
		MaxRequestBytes:  cfg.MaxRequestBytes,
		MaxResponseBytes: cfg.MaxResponseBytes,
		AllowRedirects:   cfg.AllowRedirects,
		AllowPrivateDNS:  cfg.AllowPrivateDNS,
		EnvLookup:        envLookup,
		ResolveIPs:       resolveIPs,
	})
	if err != nil {
		return nil, fmt.Errorf("custom API tool %q: %w", name, err)
	}

	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 4
	}
	maxReqBytes := cfg.MaxRequestBytes
	if maxReqBytes <= 0 {
		maxReqBytes = 1 * 1024 * 1024
	}

	epMap := make(map[string]*compiledEndpoint, len(cfg.Endpoints))
	epOrder := make([]string, 0, len(cfg.Endpoints))
	allReadOnly := true

	for _, epCfg := range cfg.Endpoints {
		ep, epErr := compileEndpoint(name, epCfg)
		if epErr != nil {
			return nil, epErr
		}
		if _, dup := epMap[ep.name]; dup {
			return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q has duplicate endpoint %q", name, ep.name)
		}
		if !ep.readOnly {
			allReadOnly = false
		}
		epMap[ep.name] = ep
		epOrder = append(epOrder, ep.name)
	}

	return &compiledTool{
		name:            name,
		description:     strings.TrimSpace(cfg.Description),
		allReadOnly:     allReadOnly,
		maxRequestBytes: maxReqBytes,
		client:          client,
		endpoints:       epMap,
		endpointOrder:   epOrder,
		sem:             make(chan struct{}, maxConc),
	}, nil
}

func compileEndpoint(toolName string, epCfg config.CustomAPIEndpointConfig) (*compiledEndpoint, error) {
	epName := strings.TrimSpace(epCfg.Name)
	if epName == "" {
		return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q has empty endpoint name", toolName)
	}
	method := strings.ToUpper(strings.TrimSpace(epCfg.Method))
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
	default:
		return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q endpoint %q has unsupported method %q", toolName, epName, epCfg.Method)
	}
	//Why: Enforce All-or-Nothing read-only invariants even if a caller constructs
	// CustomAPIEndpointConfig programmatically outside Stage A config validation.
	if (method == "PUT" || method == "PATCH" || method == "DELETE") && epCfg.ReadOnly != nil && *epCfg.ReadOnly {
		return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q endpoint %q cannot set read_only=true for %s", toolName, epName, method)
	}
	effRO := method == "GET" || method == "HEAD"
	if epCfg.ReadOnly != nil {
		effRO = *epCfg.ReadOnly
	}
	if err := netguard.ValidateEndpointPath(epCfg.Path); err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q path", toolName, epName), err)
	}
	staticHeaders, err := netguard.NormalizeHeaderMap(epCfg.Headers, netguard.ValidateStaticHeaderName)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q headers", toolName, epName), err)
	}
	for k, v := range staticHeaders {
		if err := netguard.ValidateHeaderValue(v); err != nil {
			return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q header %q", toolName, epName, k), err)
		}
	}
	secretHeaders, err := netguard.NormalizeHeaderMap(epCfg.HeadersEnv, netguard.ValidateSecretHeaderName)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q headers_env", toolName, epName), err)
	}
	for k, envName := range secretHeaders {
		if _, dup := staticHeaders[k]; dup {
			return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q endpoint %q header %q collides between headers and headers_env", toolName, epName, k)
		}
		if strings.TrimSpace(envName) == "" {
			return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q endpoint %q headers_env[%q] must not be empty", toolName, epName, k)
		}
	}
	if len(staticHeaders)+len(secretHeaders) > httpx.MaxHeaderCount {
		return nil, errcode.Newf(errcode.InvalidParams, "custom API tool %q endpoint %q header count %d exceeds limit %d", toolName, epName, len(staticHeaders)+len(secretHeaders), httpx.MaxHeaderCount)
	}

	pathSchema, err := compileOptionalSchema(epCfg.PathSchema, false)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q path_schema", toolName, epName), err)
	}
	querySchema, err := compileOptionalSchema(epCfg.QuerySchema, false)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q query_schema", toolName, epName), err)
	}
	bodySchema, err := compileOptionalSchema(epCfg.BodySchema, false)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q body_schema", toolName, epName), err)
	}
	respSchema, err := compileOptionalSchema(epCfg.ResponseSchema, true)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("custom API tool %q endpoint %q response_schema", toolName, epName), err)
	}

	return &compiledEndpoint{
		name:           epName,
		path:           epCfg.Path,
		method:         method,
		headers:        staticHeaders,
		headersEnv:     secretHeaders,
		readOnly:       effRO,
		pathSchema:     pathSchema,
		querySchema:    querySchema,
		bodySchema:     bodySchema,
		responseSchema: respSchema,
		rawRespSchema:  bytes.Clone(bytes.TrimSpace(epCfg.ResponseSchema)),
	}, nil
}

func compileOptionalSchema(raw json.RawMessage, hintOnly bool) (*schema.CompiledSchema, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, nil
	}
	if hintOnly {
		return schema.CompileHintOnly(trimmed)
	}
	return schema.Compile(trimmed)
}

// Tools returns metadata for all enabled, compiled custom API tools in config order.
func (m *Module) Tools() []ToolMeta {
	if m == nil {
		return nil
	}
	out := make([]ToolMeta, 0, len(m.tools))
	for _, t := range m.tools {
		eps := make([]EndpointMeta, 0, len(t.endpointOrder))
		for _, epName := range t.endpointOrder {
			ep := t.endpoints[epName]
			eps = append(eps, EndpointMeta{
				Name:           ep.name,
				Method:         ep.method,
				Path:           ep.path,
				ReadOnly:       ep.readOnly,
				ResponseSchema: bytes.Clone(ep.rawRespSchema),
			})
		}
		out = append(out, ToolMeta{
			Name:        t.name,
			Description: t.description,
			AllReadOnly: t.allReadOnly,
			Endpoints:   eps,
		})
	}
	return out
}
