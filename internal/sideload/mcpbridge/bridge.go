package mcpbridge

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/httpx"
	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultTimeout       = 30 * time.Second
	defaultMaxConcurrent = 4
	defaultMaxEventSize  = 1 * 1024 * 1024
	maxListToolPages     = 100
)

// ServerConfig configures a single downstream Streamable HTTP MCP server.
type ServerConfig struct {
	Name              string
	Enabled           bool
	URL               string
	ToolPrefix        string
	Required          bool
	Headers           map[string]string
	HeadersEnv        map[string]string
	AllowedTools      []string
	ReadOnlyTools     []string
	TrustReadOnlyHint bool
	Timeout           time.Duration
	MaxConcurrent     int
	AllowRedirects    bool
	AllowPrivateDNS   bool
	MaxResponseBytes  int64
	EnvLookup         func(string) (string, bool)
	ResolveIPs        func(ctx context.Context, host string) ([]netip.Addr, error)
}

// FromConfig converts a validated config.MCPServerConfig into a runtime ServerConfig.
func FromConfig(c config.MCPServerConfig) ServerConfig {
	return ServerConfig{
		Name:              c.Name,
		Enabled:           c.IsEnabled(),
		URL:               c.URL,
		ToolPrefix:        c.ToolPrefix,
		Required:          c.Required,
		Headers:           c.Headers,
		HeadersEnv:        c.HeadersEnv,
		AllowedTools:      c.AllowedTools,
		ReadOnlyTools:     c.ReadOnlyTools,
		TrustReadOnlyHint: c.TrustReadOnlyHint,
		Timeout:           c.Timeout.Duration,
		MaxConcurrent:     c.MaxConcurrent,
		AllowRedirects:    c.AllowRedirects,
		AllowPrivateDNS:   c.AllowPrivateDNS,
	}
}

// DiscoveredTool captures immutable startup-discovered metadata for one downstream tool.
type DiscoveredTool struct {
	ServerName   string
	RemoteName   string
	ExposedName  string
	Description  string
	InputSchema  any
	OutputSchema any
	ReadOnly     bool
	Annotations  *mcp.ToolAnnotations
}

// StartupWarning reports a non-fatal failure for an optional (required=false) server.
type StartupWarning struct {
	ServerName string
	Code       string
	Message    string
}

type serverConn struct {
	name     string
	timeout  time.Duration
	sem      chan struct{}
	session  *mcp.ClientSession
	redactor *redact.Redactor
	allowed  map[string]DiscoveredTool
}

// Bridge manages connected downstream Streamable HTTP MCP servers and proxies
// startup-discovered tool calls with per-server concurrency and shutdown guards.
type Bridge struct {
	moduleCtx    context.Context
	cancelModule context.CancelFunc
	accepting    atomic.Bool
	inFlight     sync.WaitGroup

	servers  map[string]*serverConn
	tools    []DiscoveredTool
	warnings []StartupWarning
}

// Start connects to each enabled downstream server, executes one-shot paginated
// ListTools discovery, and enforces fail-open vs. required=true fail-fast behavior.
func Start(ctx context.Context, configs []ServerConfig) (*Bridge, []StartupWarning, error) {
	moduleCtx, cancelModule := context.WithCancel(context.Background())
	b := &Bridge{
		moduleCtx:    moduleCtx,
		cancelModule: cancelModule,
		servers:      make(map[string]*serverConn, len(configs)),
	}
	b.accepting.Store(true)

	for _, cfg := range configs {
		if !cfg.Enabled {
			continue
		}
		sc, discovered, err := connectAndDiscover(ctx, cfg)
		if err != nil {
			msg := err.Error()
			code := string(errcode.UpstreamUnreachable)
			if c, ok := errcode.CodeOf(err); ok && c != "" {
				code = string(c)
			}
			if cfg.Required {
				_ = b.Close()
				return nil, nil, fmt.Errorf("required MCP server %q failed startup: %w", cfg.Name, err)
			}
			b.warnings = append(b.warnings, StartupWarning{
				ServerName: cfg.Name,
				Code:       code,
				Message:    msg,
			})
			continue
		}
		b.servers[cfg.Name] = sc
		b.tools = append(b.tools, discovered...)
	}

	sort.Slice(b.tools, func(i, j int) bool {
		return b.tools[i].ExposedName < b.tools[j].ExposedName
	})
	warnings := make([]StartupWarning, len(b.warnings))
	copy(warnings, b.warnings)
	return b, warnings, nil
}

func connectAndDiscover(ctx context.Context, cfg ServerConfig) (*serverConn, []DiscoveredTool, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	maxConc := cfg.MaxConcurrent
	if maxConc < 1 {
		maxConc = defaultMaxConcurrent
	}
	prefix := cfg.ToolPrefix
	if prefix == "" {
		prefix = cfg.Name
	}

	httpClient, redactor, err := newBridgeHTTPClient(cfg)
	if err != nil {
		return nil, nil, err
	}

	client := mcp.NewClient(&mcp.Implementation{
		Name:    "workspace-mcp",
		Version: "0.6.0",
	}, nil)
	//Why: DisableStandaloneSSE avoids holding open idle GET SSE streams because discovery
	// is strictly one-shot at startup and CallTool invocations are request-response.
	// MaxRetries=-1 prevents reconnect storms against unreachable downstream servers.
	transport := &mcp.StreamableClientTransport{
		Endpoint:             cfg.URL,
		HTTPClient:           httpClient,
		MaxRetries:           -1,
		DisableStandaloneSSE: true,
		MaxEventSize:         defaultMaxEventSize,
	}

	startupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	session, err := client.Connect(startupCtx, transport, nil)
	if err != nil {
		return nil, nil, errcode.Wrap(errcode.UpstreamUnreachable, redactor.ScrubString(err.Error()), err)
	}

	remoteTools, err := listAllTools(startupCtx, session)
	if err != nil {
		_ = session.Close()
		return nil, nil, errcode.Wrap(errcode.UpstreamUnreachable, redactor.ScrubString(err.Error()), err)
	}

	discovered, allowedMap, err := filterAndClassifyTools(cfg, prefix, remoteTools)
	if err != nil {
		_ = session.Close()
		return nil, nil, err
	}

	return &serverConn{
		name:     cfg.Name,
		timeout:  timeout,
		sem:      make(chan struct{}, maxConc),
		session:  session,
		redactor: redactor,
		allowed:  allowedMap,
	}, discovered, nil
}

func listAllTools(ctx context.Context, session *mcp.ClientSession) ([]*mcp.Tool, error) {
	var all []*mcp.Tool
	var cursor string
	for page := 0; page < maxListToolPages; page++ {
		res, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			return all, nil
		}
		cursor = res.NextCursor
	}
	return nil, fmt.Errorf("exceeded maximum %d tools/list pages", maxListToolPages)
}

func filterAndClassifyTools(cfg ServerConfig, prefix string, remote []*mcp.Tool) ([]DiscoveredTool, map[string]DiscoveredTool, error) {
	allowSet := make(map[string]struct{}, len(cfg.AllowedTools))
	for _, name := range cfg.AllowedTools {
		allowSet[name] = struct{}{}
	}
	readOnlySet := make(map[string]struct{}, len(cfg.ReadOnlyTools))
	for _, name := range cfg.ReadOnlyTools {
		readOnlySet[name] = struct{}{}
	}

	discovered := make([]DiscoveredTool, 0, len(remote))
	allowedMap := make(map[string]DiscoveredTool, len(remote))
	for _, t := range remote {
		if t == nil {
			continue
		}
		if len(allowSet) > 0 {
			if _, ok := allowSet[t.Name]; !ok {
				continue
			}
		}
		exposed := prefix + "_" + t.Name
		if err := toolmeta.ValidateToolName(exposed); err != nil {
			return nil, nil, errcode.Wrap(errcode.InvalidParams,
				fmt.Sprintf("invalid exposed tool name %q for server %q remote tool %q", exposed, cfg.Name, t.Name), err)
		}
		readOnly := false
		if _, ok := readOnlySet[t.Name]; ok {
			readOnly = true
		} else if cfg.TrustReadOnlyHint && t.Annotations != nil && t.Annotations.ReadOnlyHint {
			readOnly = true
		}
		dt := DiscoveredTool{
			ServerName:   cfg.Name,
			RemoteName:   t.Name,
			ExposedName:  exposed,
			Description:  strings.TrimSpace(t.Description),
			InputSchema:  t.InputSchema,
			OutputSchema: t.OutputSchema,
			ReadOnly:     readOnly,
			Annotations:  t.Annotations,
		}
		discovered = append(discovered, dt)
		allowedMap[t.Name] = dt
	}
	return discovered, allowedMap, nil
}

// Tools returns a defensive sorted copy of all startup-discovered tools.
func (b *Bridge) Tools() []DiscoveredTool {
	if b == nil || len(b.tools) == 0 {
		return nil
	}
	out := make([]DiscoveredTool, len(b.tools))
	copy(out, b.tools)
	return out
}

// Warnings returns a defensive copy of non-fatal startup warnings.
func (b *Bridge) Warnings() []StartupWarning {
	if b == nil || len(b.warnings) == 0 {
		return nil
	}
	out := make([]StartupWarning, len(b.warnings))
	copy(out, b.warnings)
	return out
}

// CallTool invokes a startup-discovered remote tool on serverName under per-server
// concurrency, timeout, and shutdown guardrails.
func (b *Bridge) CallTool(ctx context.Context, serverName, remoteName string, args map[string]any) (*mcp.CallToolResult, error) {
	if b == nil || !b.accepting.Load() {
		return nil, errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	sc, ok := b.servers[serverName]
	if !ok {
		return nil, errcode.Newf(errcode.InvalidParams, "unknown or unavailable MCP server %q", serverName)
	}
	if _, ok := sc.allowed[remoteName]; !ok {
		return nil, errcode.Newf(errcode.InvalidParams, "tool %q is not discovered or allowed on MCP server %q", remoteName, serverName)
	}

	b.inFlight.Add(1)
	defer b.inFlight.Done()

	mergedCtx, cancelMerge, cancelSource := httpx.MergeCancelContext(ctx, b.moduleCtx)
	defer cancelMerge()

	callCtx, cancelTimeout := context.WithTimeout(mergedCtx, sc.timeout)
	defer cancelTimeout()

	select {
	case sc.sem <- struct{}{}:
		defer func() { <-sc.sem }()
	case <-callCtx.Done():
		return nil, classifyCallError(callCtx.Err(), ctx, callCtx, cancelSource, sc.redactor)
	}

	res, err := sc.session.CallTool(callCtx, &mcp.CallToolParams{
		Name:      remoteName,
		Arguments: args,
	})
	if err != nil {
		return nil, classifyCallError(err, ctx, callCtx, cancelSource, sc.redactor)
	}
	return res, nil
}

func classifyCallError(err error, reqCtx, callCtx context.Context, cancelSource func() httpx.CancelSource, redactor *redact.Redactor) error {
	if cancelSource() == httpx.CancelShutdown {
		return errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	if cancelSource() == httpx.CancelClient && reqCtx != nil && reqCtx.Err() != nil {
		return reqCtx.Err()
	}
	if errors.Is(err, context.DeadlineExceeded) || (callCtx != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded)) {
		return errcode.New(errcode.UpstreamTimeout, "upstream MCP call timed out")
	}
	if code, ok := errcode.CodeOf(err); ok && code != "" {
		return errcode.New(code, redactor.ScrubString(err.Error()))
	}
	return errcode.New(errcode.UpstreamUnreachable, redactor.ScrubString(err.Error()))
}

// StopAccepting stops new CallTool calls from starting.
func (b *Bridge) StopAccepting() {
	if b != nil {
		b.accepting.Store(false)
	}
}

// CancelActive cancels all in-flight CallTool contexts.
func (b *Bridge) CancelActive() {
	if b != nil && b.cancelModule != nil {
		b.cancelModule()
	}
}

// Close stops accepting calls, cancels active calls, waits for in-flight calls
// to finish, and closes all downstream ClientSessions.
func (b *Bridge) Close() error {
	if b == nil {
		return nil
	}
	b.StopAccepting()
	b.CancelActive()
	b.inFlight.Wait()

	var errs []error
	for _, sc := range b.servers {
		if sc.session != nil {
			if err := sc.session.Close(); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
