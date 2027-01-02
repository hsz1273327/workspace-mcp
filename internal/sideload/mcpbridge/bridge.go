package mcpbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/redact"
	"github.com/hsz1273327/workspace-mcp/internal/schema"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/httpx"
	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	defaultTimeout       = 30 * time.Second
	defaultMaxConcurrent = 4
	defaultMaxEventSize  = 1 * 1024 * 1024
	maxListToolPages     = 100
	maxDiscoveredTools   = 1000
)

// DefaultClientVersion is reported in the MCP client Implementation header when
// ServerConfig.ClientVersion is empty. main overrides this with the build version.
var DefaultClientVersion = "dev"

// errExposedCollision marks colliding exposed tool names so Start always
// fails fast regardless of whether a server is marked required=false.
var errExposedCollision = errors.New("exposed tool name collision")

// ServerConfig configures a single downstream Streamable HTTP MCP server.
type ServerConfig struct {
	Name                string
	Enabled             bool
	URL                 string
	ToolPrefix          string
	ExposeMode          string
	CompactDescriptions bool
	Required            bool
	Headers             map[string]string
	HeadersEnv          map[string]string
	AllowedTools        []string
	ReadOnlyTools       []string
	TrustReadOnlyHint   bool
	Timeout             time.Duration
	MaxConcurrent       int
	AllowRedirects      bool
	AllowPrivateDNS     bool
	MaxResponseBytes    int64
	ClientVersion       string
	EnvLookup           func(string) (string, bool)
	ResolveIPs          func(ctx context.Context, host string) ([]netip.Addr, error)
}

// EffectiveExposeMode returns the normalized expose mode ("direct" when empty).
func (c ServerConfig) EffectiveExposeMode() string {
	if c.ExposeMode == "" {
		return config.MCPExposeModeDirect
	}
	return c.ExposeMode
}

// FromConfig converts a validated config.MCPServerConfig into a runtime ServerConfig.
func FromConfig(c config.MCPServerConfig) ServerConfig {
	return ServerConfig{
		Name:                c.Name,
		Enabled:             c.IsEnabled(),
		URL:                 c.URL,
		ToolPrefix:          c.ToolPrefix,
		ExposeMode:          c.EffectiveExposeMode(),
		CompactDescriptions: c.CompactDescriptions,
		Required:            c.Required,
		Headers:             c.Headers,
		HeadersEnv:          c.HeadersEnv,
		AllowedTools:        c.AllowedTools,
		ReadOnlyTools:       c.ReadOnlyTools,
		TrustReadOnlyHint:   c.TrustReadOnlyHint,
		Timeout:             c.Timeout.Duration,
		MaxConcurrent:       c.MaxConcurrent,
		AllowRedirects:      c.AllowRedirects,
		AllowPrivateDNS:     c.AllowPrivateDNS,
	}
}

// DiscoveredTool captures immutable startup-discovered metadata for one downstream tool.
// ExposedName always holds the canonical RBAC key (<prefix>_<action>).
type DiscoveredTool struct {
	ServerName            string
	RemoteName            string
	ExposedName           string
	Description           string
	InputSchema           any
	NormalizedInputSchema json.RawMessage
	CompiledSchema        *schema.CompiledSchema
	OutputSchema          any
	ReadOnly              bool
	Annotations           *mcp.ToolAnnotations
}

// DiscoveredServer captures immutable startup-discovered metadata for one connected downstream server.
type DiscoveredServer struct {
	Name                string
	ToolPrefix          string
	ExposeMode          string
	CompactDescriptions bool
	AllReadOnly         bool
	Actions             []DiscoveredTool
}

// StartupWarning reports a non-fatal failure for an optional (required=false) server.
type StartupWarning struct {
	ServerName string
	Code       string
	Message    string
}

type serverConn struct {
	name      string
	timeout   time.Duration
	sem       chan struct{}
	session   *mcp.ClientSession
	httpxCli  *httpx.Client
	redactor  *redact.Redactor
	allowed   map[string]DiscoveredTool
}

// Bridge manages connected downstream Streamable HTTP MCP servers and proxies
// startup-discovered tool calls with per-server concurrency and shutdown guards.
type Bridge struct {
	moduleCtx    context.Context
	cancelModule context.CancelFunc

	mu           sync.Mutex
	stopping     bool
	closeStarted bool
	closeDone    chan struct{}
	closeErr     error
	inFlight     sync.WaitGroup

	servers    map[string]*serverConn
	serverList []DiscoveredServer
	tools      []DiscoveredTool
	warnings   []StartupWarning
}

// Start connects to each enabled downstream server, executes one-shot paginated
// ListTools discovery, and enforces fail-open vs. required=true fail-fast behavior.
func Start(ctx context.Context, configs []ServerConfig) (*Bridge, []StartupWarning, error) {
	seenNames := make(map[string]struct{}, len(configs))
	for _, cfg := range configs {
		if !cfg.Enabled {
			continue
		}
		if _, dup := seenNames[cfg.Name]; dup {
			return nil, nil, errcode.Newf(errcode.InvalidParams, "duplicate MCP server name %q", cfg.Name)
		}
		seenNames[cfg.Name] = struct{}{}
	}

	moduleCtx, cancelModule := context.WithCancel(context.Background())
	b := &Bridge{
		moduleCtx:    moduleCtx,
		cancelModule: cancelModule,
		servers:      make(map[string]*serverConn, len(configs)),
	}
	seenExposed := make(map[string]string)
	seenCanonical := make(map[string]string)

	for _, cfg := range configs {
		if !cfg.Enabled {
			continue
		}
		sc, ds, err := connectAndDiscover(ctx, cfg)
		if err != nil {
			code := string(errcode.UpstreamUnreachable)
			if c, ok := errcode.CodeOf(err); ok && c != "" {
				code = string(c)
			}
			detail := err.Error()
			if ce, ok := err.(*errcode.Error); ok && ce != nil && ce.Message != "" {
				detail = ce.Message
			}
			if cfg.Required {
				_ = b.Close()
				return nil, nil, errcode.Wrap(errcode.Code(code), fmt.Sprintf("required MCP server %q failed startup: %s", cfg.Name, detail), err)
			}
			b.warnings = append(b.warnings, StartupWarning{
				ServerName: cfg.Name,
				Code:       code,
				Message:    err.Error(),
			})
			continue
		}
		if err := registerServerNamespaces(ds, seenExposed, seenCanonical, sc.redactor); err != nil {
			_ = sc.session.Close()
			_ = b.Close()
			detail := err.Error()
			if ce, ok := err.(*errcode.Error); ok && ce != nil && ce.Message != "" {
				detail = ce.Message
			}
			return nil, nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("MCP server %q failed startup: %s", cfg.Name, detail), err)
		}
		b.servers[cfg.Name] = sc
		b.serverList = append(b.serverList, ds)
		b.tools = append(b.tools, ds.Actions...)
	}

	sort.Slice(b.serverList, func(i, j int) bool {
		return b.serverList[i].Name < b.serverList[j].Name
	})
	sort.Slice(b.tools, func(i, j int) bool {
		return b.tools[i].ExposedName < b.tools[j].ExposedName
	})
	warnings := make([]StartupWarning, len(b.warnings))
	copy(warnings, b.warnings)
	return b, warnings, nil
}

// registerServerNamespaces enforces Stage 3 global dual-namespace uniqueness
// across exposed tools/list names and canonical RBAC keys (always fail-fast).
func registerServerNamespaces(ds DiscoveredServer, seenExposed, seenCanonical map[string]string, redactor *redact.Redactor) error {
	if ds.ExposeMode == config.MCPExposeModeAction {
		if prev, dup := seenExposed[ds.ToolPrefix]; dup {
			msg := fmt.Sprintf("exposed aggregate tool name %q collides with %s", ds.ToolPrefix, prev)
			return errcode.Wrap(errcode.InvalidParams, redactor.ScrubString(msg), errExposedCollision)
		}
	} else {
		for _, dt := range ds.Actions {
			if prev, dup := seenExposed[dt.ExposedName]; dup {
				msg := fmt.Sprintf("exposed tool name %q collides with %s", dt.ExposedName, prev)
				return errcode.Wrap(errcode.InvalidParams, redactor.ScrubString(msg), errExposedCollision)
			}
		}
	}
	for _, dt := range ds.Actions {
		if prev, dup := seenCanonical[dt.ExposedName]; dup {
			msg := fmt.Sprintf("canonical RBAC key %q collides with %s", dt.ExposedName, prev)
			return errcode.Wrap(errcode.InvalidParams, redactor.ScrubString(msg), errExposedCollision)
		}
	}

	if ds.ExposeMode == config.MCPExposeModeAction {
		seenExposed[ds.ToolPrefix] = ds.Name + " (action)"
	} else {
		for _, dt := range ds.Actions {
			seenExposed[dt.ExposedName] = ds.Name + "/" + dt.RemoteName
		}
	}
	for _, dt := range ds.Actions {
		seenCanonical[dt.ExposedName] = ds.Name + "/" + dt.RemoteName
	}
	return nil
}

func connectAndDiscover(ctx context.Context, cfg ServerConfig) (*serverConn, DiscoveredServer, error) {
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
	exposeMode := cfg.EffectiveExposeMode()
	switch exposeMode {
	case config.MCPExposeModeDirect, config.MCPExposeModeAction:
	default:
		return nil, DiscoveredServer{}, errcode.Newf(errcode.InvalidParams, "invalid expose_mode %q for server %q", cfg.ExposeMode, cfg.Name)
	}
	if exposeMode == config.MCPExposeModeAction {
		if err := toolmeta.ValidateToolName(prefix); err != nil {
			return nil, DiscoveredServer{}, errcode.Newf(errcode.InvalidParams, "invalid action-mode tool prefix %q for server %q: %s", prefix, cfg.Name, err.Error())
		}
	}

	httpClient, hc, redactor, err := newBridgeHTTPClient(cfg)
	if err != nil {
		return nil, DiscoveredServer{}, err
	}

	clientVersion := strings.TrimSpace(cfg.ClientVersion)
	if clientVersion == "" {
		clientVersion = strings.TrimSpace(DefaultClientVersion)
	}
	if clientVersion == "" {
		clientVersion = "dev"
	}
	client := mcp.NewClient(&mcp.Implementation{
		Name:    "workspace-mcp",
		Version: clientVersion,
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
		hc.CloseIdleConnections()
		return nil, DiscoveredServer{}, classifyTransportError(err, ctx, startupCtx, nil, redactor)
	}

	remoteTools, err := listAllTools(startupCtx, session)
	if err != nil {
		_ = session.Close()
		hc.CloseIdleConnections()
		return nil, DiscoveredServer{}, classifyTransportError(err, ctx, startupCtx, nil, redactor)
	}

	discovered, allowedMap, err := filterAndClassifyTools(cfg, prefix, exposeMode, remoteTools, redactor)
	if err != nil {
		_ = session.Close()
		hc.CloseIdleConnections()
		return nil, DiscoveredServer{}, err
	}

	allReadOnly := len(discovered) > 0
	for _, dt := range discovered {
		if !dt.ReadOnly {
			allReadOnly = false
			break
		}
	}
	ds := DiscoveredServer{
		Name:                cfg.Name,
		ToolPrefix:          prefix,
		ExposeMode:          exposeMode,
		CompactDescriptions: cfg.CompactDescriptions,
		AllReadOnly:         allReadOnly,
		Actions:             discovered,
	}

	return &serverConn{
		name:     cfg.Name,
		timeout:  timeout,
		sem:      make(chan struct{}, maxConc),
		session:  session,
		httpxCli: hc,
		redactor: redactor,
		allowed:  allowedMap,
	}, ds, nil
}

func listAllTools(ctx context.Context, session *mcp.ClientSession) ([]*mcp.Tool, error) {
	var all []*mcp.Tool
	var cursor string
	for page := 0; page < maxListToolPages; page++ {
		res, err := session.ListTools(ctx, &mcp.ListToolsParams{Cursor: cursor})
		if err != nil {
			return nil, err
		}
		if len(all)+len(res.Tools) > maxDiscoveredTools {
			return nil, fmt.Errorf("exceeded maximum %d discovered tools across pages", maxDiscoveredTools)
		}
		all = append(all, res.Tools...)
		if res.NextCursor == "" {
			return all, nil
		}
		cursor = res.NextCursor
	}
	return nil, fmt.Errorf("exceeded maximum %d tools/list pages", maxListToolPages)
}

func filterAndClassifyTools(cfg ServerConfig, prefix, exposeMode string, remote []*mcp.Tool, redactor *redact.Redactor) ([]DiscoveredTool, map[string]DiscoveredTool, error) {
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
	localRemote := make(map[string]struct{}, len(remote))
	localExposed := make(map[string]string, len(remote))
	for _, t := range remote {
		if t == nil {
			continue
		}
		if len(allowSet) > 0 {
			if _, ok := allowSet[t.Name]; !ok {
				continue
			}
		}
		if t.Name == "" {
			msg := fmt.Sprintf("empty remote tool name on server %q", cfg.Name)
			return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
		}
		if _, dup := localRemote[t.Name]; dup {
			msg := fmt.Sprintf("duplicate remote tool name %q on server %q", t.Name, cfg.Name)
			return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
		}
		localRemote[t.Name] = struct{}{}

		exposed := prefix + "_" + t.Name
		if err := toolmeta.ValidateToolName(exposed); err != nil {
			msg := fmt.Sprintf("invalid exposed tool name %q for server %q remote tool %q: %s", exposed, cfg.Name, t.Name, err.Error())
			return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
		}
		if prev, dup := localExposed[exposed]; dup {
			msg := fmt.Sprintf("exposed tool name %q collides with %s on server %q", exposed, prev, cfg.Name)
			return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
		}
		localExposed[exposed] = cfg.Name + "/" + t.Name

		var normSchema json.RawMessage
		var compiled *schema.CompiledSchema
		if exposeMode == config.MCPExposeModeAction {
			if t.Name == "describe" {
				msg := fmt.Sprintf("remote tool name %q on server %q is reserved in action expose_mode", t.Name, cfg.Name)
				return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
			}
			var err error
			normSchema, compiled, err = compileActionInputSchema(t.InputSchema)
			if err != nil {
				msg := fmt.Sprintf("server %q remote tool %q inputSchema unsupported in action mode: %s", cfg.Name, t.Name, err.Error())
				return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
			}
		}

		readOnly := false
		if _, ok := readOnlySet[t.Name]; ok {
			readOnly = true
		} else if cfg.TrustReadOnlyHint && t.Annotations != nil && t.Annotations.ReadOnlyHint {
			readOnly = true
		}
		dt := DiscoveredTool{
			ServerName:            cfg.Name,
			RemoteName:            t.Name,
			ExposedName:           exposed,
			Description:           strings.TrimSpace(t.Description),
			InputSchema:           t.InputSchema,
			NormalizedInputSchema: normSchema,
			CompiledSchema:        compiled,
			OutputSchema:          t.OutputSchema,
			ReadOnly:              readOnly,
			Annotations:           sanitizeAnnotations(t.Annotations, readOnly),
		}
		discovered = append(discovered, dt)
		allowedMap[t.Name] = dt
	}

	if exposeMode == config.MCPExposeModeAction && len(discovered) == 0 {
		msg := fmt.Sprintf("server %q in action expose_mode has 0 allowed upstream tools", cfg.Name)
		return nil, nil, errcode.New(errcode.InvalidParams, redactor.ScrubString(msg))
	}
	sort.Slice(discovered, func(i, j int) bool {
		return discovered[i].RemoteName < discovered[j].RemoteName
	})
	return discovered, allowedMap, nil
}

var defaultObjectSchema = json.RawMessage(`{"type":"object"}`)

func compileActionInputSchema(raw any) (json.RawMessage, *schema.CompiledSchema, error) {
	var data []byte
	if raw != nil {
		switch v := raw.(type) {
		case json.RawMessage:
			data = bytes.TrimSpace(v)
		case []byte:
			data = bytes.TrimSpace(v)
		default:
			var err error
			data, err = json.Marshal(v)
			if err != nil {
				return nil, nil, fmt.Errorf("marshal inputSchema: %w", err)
			}
			data = bytes.TrimSpace(data)
		}
	}
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		data = append([]byte(nil), defaultObjectSchema...)
	}
	compiled, err := schema.Compile(data)
	if err != nil {
		return nil, nil, err
	}
	return json.RawMessage(data), compiled, nil
}

// sanitizeAnnotations clones downstream annotations and forces ReadOnlyHint to
// match the server's trusted classification instead of passing untrusted hints verbatim.
func sanitizeAnnotations(src *mcp.ToolAnnotations, readOnly bool) *mcp.ToolAnnotations {
	out := &mcp.ToolAnnotations{ReadOnlyHint: readOnly}
	if src != nil {
		out.Title = src.Title
	}
	return out
}

func cloneDiscoveredTool(t DiscoveredTool) DiscoveredTool {
	cp := t
	cp.NormalizedInputSchema = bytes.Clone(t.NormalizedInputSchema)
	if t.Annotations != nil {
		ann := *t.Annotations
		cp.Annotations = &ann
	}
	return cp
}

// Tools returns a sorted copy of all startup-discovered tools (cloning slice,
// normalized schema bytes, and annotation structs; CompiledSchema and SDK
// InputSchema/OutputSchema remain immutable shared metadata).
func (b *Bridge) Tools() []DiscoveredTool {
	if b == nil || len(b.tools) == 0 {
		return nil
	}
	out := make([]DiscoveredTool, len(b.tools))
	for i, t := range b.tools {
		out[i] = cloneDiscoveredTool(t)
	}
	return out
}

// Servers returns a sorted copy of all connected downstream servers and their actions.
func (b *Bridge) Servers() []DiscoveredServer {
	if b == nil || len(b.serverList) == 0 {
		return nil
	}
	out := make([]DiscoveredServer, len(b.serverList))
	for i, s := range b.serverList {
		cp := s
		cp.Actions = make([]DiscoveredTool, len(s.Actions))
		for j, act := range s.Actions {
			cp.Actions[j] = cloneDiscoveredTool(act)
		}
		out[i] = cp
	}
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

func (b *Bridge) enterInFlight() bool {
	if b == nil {
		return false
	}
	//Why: Synchronize stopping check with inFlight.Add under mu so Close cannot
	// call inFlight.Wait while a concurrent CallTool is about to increment the counter.
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.stopping {
		return false
	}
	b.inFlight.Add(1)
	return true
}

// CallTool invokes a startup-discovered remote tool on serverName under per-server
// concurrency, timeout, and shutdown guardrails.
func (b *Bridge) CallTool(ctx context.Context, serverName, remoteName string, args map[string]any) (*mcp.CallToolResult, error) {
	if !b.enterInFlight() {
		return nil, errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	defer b.inFlight.Done()

	sc, ok := b.servers[serverName]
	if !ok {
		return nil, errcode.Newf(errcode.InvalidParams, "unknown or unavailable MCP server %q", serverName)
	}
	if _, ok := sc.allowed[remoteName]; !ok {
		return nil, errcode.Newf(errcode.InvalidParams, "tool %q is not discovered or allowed on MCP server %q", remoteName, serverName)
	}

	mergedCtx, cancelMerge, cancelSource := httpx.MergeCancelContext(ctx, b.moduleCtx)
	defer cancelMerge()

	callCtx, cancelTimeout := context.WithTimeout(mergedCtx, sc.timeout)
	defer cancelTimeout()

	//Why: Acquire per-server concurrency non-blockingly so a saturated downstream server
	// returns queue_full immediately instead of pinning global execution.max_sync_tasks slots.
	select {
	case sc.sem <- struct{}{}:
		defer func() { <-sc.sem }()
	default:
		return nil, errcode.Newf(errcode.QueueFull, "MCP server %q concurrency limit reached", serverName)
	}

	res, err := sc.session.CallTool(callCtx, &mcp.CallToolParams{
		Name:      remoteName,
		Arguments: args,
	})
	if err != nil {
		return nil, classifyTransportError(err, ctx, callCtx, cancelSource, sc.redactor)
	}
	return res, nil
}

func classifyTransportError(err error, reqCtx, callCtx context.Context, cancelSource func() httpx.CancelSource, redactor *redact.Redactor) error {
	if httpx.IsRedirectBlockedError(err) {
		return errcode.New(errcode.RedirectBlocked, redactor.ScrubString(err.Error()))
	}
	if cancelSource != nil && cancelSource() == httpx.CancelShutdown {
		return errcode.New(errcode.ServerShuttingDown, "server is shutting down")
	}
	if cancelSource != nil && cancelSource() == httpx.CancelClient && reqCtx != nil && reqCtx.Err() != nil {
		return reqCtx.Err()
	}
	if isTimeoutErr(err, callCtx) {
		return errcode.New(errcode.UpstreamTimeout, "upstream MCP call timed out")
	}
	var ce *errcode.Error
	if errors.As(err, &ce) && ce != nil && ce.Code != "" {
		//Why: Scrub ce.Message directly instead of ce.Error() so the error code prefix is not duplicated.
		return errcode.New(ce.Code, redactor.ScrubString(ce.Message))
	}
	return errcode.New(errcode.UpstreamUnreachable, redactor.ScrubString(err.Error()))
}

func isTimeoutErr(err error, callCtx context.Context) bool {
	if errors.Is(err, context.DeadlineExceeded) || (callCtx != nil && errors.Is(callCtx.Err(), context.DeadlineExceeded)) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// StopAccepting stops new CallTool calls from starting.
func (b *Bridge) StopAccepting() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.stopping = true
	b.mu.Unlock()
}

// CancelActive cancels all in-flight CallTool contexts.
func (b *Bridge) CancelActive() {
	if b != nil && b.cancelModule != nil {
		b.cancelModule()
	}
}

// Close idempotently stops accepting calls, cancels active calls, waits for
// in-flight calls to finish, and closes all downstream ClientSessions.
func (b *Bridge) Close() error {
	return b.CloseContext(context.Background())
}

// CloseContext stops accepting calls, cancels active calls, and waits for in-flight
// calls and downstream ClientSession closes up to ctx's deadline using single-leader
// teardown so repeated/concurrent callers never leak goroutines or race on closeErr.
func (b *Bridge) CloseContext(ctx context.Context) error {
	if b == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	//Why: Single-leader election guarantees closeErr is written strictly before close(done)
	// and never read until <-done succeeds, eliminating data races and duplicate teardown goroutines.
	b.mu.Lock()
	b.stopping = true
	if b.closeDone == nil {
		b.closeDone = make(chan struct{})
	}
	done := b.closeDone
	isLeader := !b.closeStarted
	b.closeStarted = true
	b.mu.Unlock()

	b.CancelActive()

	if isLeader {
		go func() {
			defer close(done)
			b.inFlight.Wait()

			var wg sync.WaitGroup
			var errMu sync.Mutex
			var errs []error
			for _, sc := range b.servers {
				if sc.session == nil {
					continue
				}
				sc := sc
				wg.Add(1)
				go func() {
					defer wg.Done()
					if err := sc.session.Close(); err != nil {
						errMu.Lock()
						errs = append(errs, errors.New(sc.redactor.ScrubString(err.Error())))
						errMu.Unlock()
					}
				}()
			}
			wg.Wait()
			for _, sc := range b.servers {
				if sc.httpxCli != nil {
					sc.httpxCli.CloseIdleConnections()
				}
			}
			b.closeErr = errors.Join(errs...)
		}()
	}

	select {
	case <-done:
		return b.closeErr
	default:
	}

	select {
	case <-done:
		return b.closeErr
	case <-ctx.Done():
		select {
		case <-done:
			return b.closeErr
		default:
			return ctx.Err()
		}
	}
}
