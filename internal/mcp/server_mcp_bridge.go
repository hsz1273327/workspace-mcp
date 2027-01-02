package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/mcpbridge"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const mcpBridgeSideloadModuleName = "mcp_servers"

type mcpBridgeSideloadModule struct {
	configs     []mcpbridge.ServerConfig
	authz       *security.ClientAuthorizer
	acquireSlot func() (func(), error)

	mu       sync.Mutex
	bridge   *mcpbridge.Bridge
	stopping bool
	ctx      context.Context
	cancel   context.CancelFunc
}

func hasEnabledMCPServers(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, s := range cfg.Sideload.MCPServers {
		if s.IsEnabled() {
			return true
		}
	}
	return false
}

func newMCPBridgeSideloadModule(deps Dependencies, authz *security.ClientAuthorizer) SideloadModule {
	var acquireSlot func() (func(), error)
	if deps.Tasks != nil {
		//Why: Inject task.Manager.TryAcquireSyncSlot as a neutral closure so Layer 2
		// internal/sideload/mcpbridge stays decoupled from internal/task.
		acquireSlot = deps.Tasks.TryAcquireSyncSlot
	}
	cfgs := make([]mcpbridge.ServerConfig, 0, len(deps.Config.Sideload.MCPServers))
	for _, s := range deps.Config.Sideload.MCPServers {
		cfgs = append(cfgs, mcpbridge.FromConfig(s))
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &mcpBridgeSideloadModule{
		configs:     cfgs,
		authz:       authz,
		acquireSlot: acquireSlot,
		ctx:         ctx,
		cancel:      cancel,
	}
}

func (m *mcpBridgeSideloadModule) Name() string {
	return mcpBridgeSideloadModuleName
}

func (m *mcpBridgeSideloadModule) Start(srv *sdkmcp.Server, _ *http.ServeMux) error {
	if srv == nil {
		return errors.New("MCP server is required to start mcp_servers module")
	}
	bridge, warnings, err := mcpbridge.Start(m.ctx, m.configs)
	if err != nil {
		return fmt.Errorf("initialize mcp_servers bridge: %w", err)
	}
	for _, w := range warnings {
		log.Printf("WARN: mcp_servers optional server %q skipped (%s): %s", w.ServerName, w.Code, w.Message)
	}

	servers := bridge.Servers()
	var directTools []security.DynamicSideloadTool
	var aggregates []security.DynamicSideloadAggregate
	for _, ds := range servers {
		if ds.ExposeMode == config.MCPExposeModeAction {
			if m.authz.IsStaticToolName(ds.ToolPrefix) {
				bridge.StopAccepting()
				bridge.CancelActive()
				_ = bridge.Close()
				return fmt.Errorf("mcp_servers aggregate tool %q (from %s) collides with an existing built-in or custom_api_tools name",
					ds.ToolPrefix, ds.Name)
			}
			agg := security.DynamicSideloadAggregate{
				ExposedName: ds.ToolPrefix,
				Actions:     make([]security.DynamicSideloadTool, 0, len(ds.Actions)),
			}
			for _, dt := range ds.Actions {
				if m.authz.IsStaticToolName(dt.ExposedName) {
					bridge.StopAccepting()
					bridge.CancelActive()
					_ = bridge.Close()
					return fmt.Errorf("mcp_servers canonical action key %q (from %s/%s) collides with an existing built-in or custom_api_tools name",
						dt.ExposedName, dt.ServerName, dt.RemoteName)
				}
				agg.Actions = append(agg.Actions, security.DynamicSideloadTool{
					Name:     dt.ExposedName,
					ReadOnly: dt.ReadOnly,
				})
			}
			aggregates = append(aggregates, agg)
			continue
		}
		for _, dt := range ds.Actions {
			if m.authz.IsStaticToolName(dt.ExposedName) {
				bridge.StopAccepting()
				bridge.CancelActive()
				_ = bridge.Close()
				return fmt.Errorf("mcp_servers tool %q (from %s/%s) collides with an existing built-in or custom_api_tools name",
					dt.ExposedName, dt.ServerName, dt.RemoteName)
			}
			directTools = append(directTools, security.DynamicSideloadTool{
				Name:     dt.ExposedName,
				ReadOnly: dt.ReadOnly,
			})
		}
	}
	if err := m.authz.RegisterDynamicSideloadRegistry(directTools, aggregates); err != nil {
		bridge.StopAccepting()
		bridge.CancelActive()
		_ = bridge.Close()
		return fmt.Errorf("register mcp_servers RBAC metadata: %w", err)
	}

	m.mu.Lock()
	m.bridge = bridge
	stopping := m.stopping
	m.mu.Unlock()
	if stopping {
		bridge.StopAccepting()
		bridge.CancelActive()
		_ = bridge.Close()
		return nil
	}

	actionServers := make(map[string]mcpbridge.DiscoveredServer)
	for _, ds := range servers {
		if ds.ExposeMode == config.MCPExposeModeAction {
			spec, err := buildMCPBridgeActionToolSpec(ds)
			if err != nil {
				bridge.StopAccepting()
				bridge.CancelActive()
				_ = bridge.Close()
				return fmt.Errorf("build action tool spec for %q: %w", ds.Name, err)
			}
			srv.AddTool(spec, m.makeActionToolHandler(ds))
			actionServers[ds.ToolPrefix] = ds
			continue
		}
		for _, dt := range ds.Actions {
			srv.AddTool(buildMCPBridgeToolSpec(dt, ds.CompactDescriptions), m.makeToolHandler(dt))
		}
	}
	if len(actionServers) > 0 {
		srv.AddReceivingMiddleware(m.actionListRewritingMiddleware(actionServers))
	}
	return nil
}

func (m *mcpBridgeSideloadModule) StopAccepting() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.stopping = true
	b := m.bridge
	m.mu.Unlock()
	if b != nil {
		b.StopAccepting()
	}
}

func (m *mcpBridgeSideloadModule) CancelActive() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel := m.cancel
	b := m.bridge
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if b != nil {
		b.CancelActive()
	}
}

func (m *mcpBridgeSideloadModule) Close(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.stopping = true
	cancel := m.cancel
	b := m.bridge
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if b == nil {
		return nil
	}
	err := b.CloseContext(ctx)
	if err == nil {
		m.mu.Lock()
		if m.bridge == b {
			m.bridge = nil
		}
		m.mu.Unlock()
	}
	return err
}

func (m *mcpBridgeSideloadModule) makeToolHandler(dt mcpbridge.DiscoveredTool) sdkmcp.ToolHandler {
	return func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		if !dt.ReadOnly {
			//Why: Enforce fail-closed write RBAC for every proxied MCP tool not explicitly
			// classified as read-only via read_only_tools or trust_readonly_hint.
			if !m.authz.AuthorizeSideloadWrite(ctx, dt.ExposedName) {
				markAuditDenied(ctx)
				clientID := security.OAuthClientIDFromContext(ctx)
				return nil, fmt.Errorf("%w: client %q is not permitted to invoke write sideload tool %q", errAccessDenied, clientID, dt.ExposedName)
			}
		}

		if m.acquireSlot != nil {
			release, err := m.acquireSlot()
			if err != nil {
				var ec *errcode.Error
				if errors.As(err, &ec) {
					recordAuditError(ctx, ec)
					return errcodeToolResult(ec)
				}
				ec = errcode.Wrap(errcode.QueueFull, "sync task slot unavailable", err)
				recordAuditError(ctx, ec)
				return errcodeToolResult(ec)
			}
			defer release()
		}

		var rawArgs json.RawMessage
		if req != nil && req.Params != nil {
			rawArgs = req.Params.Arguments
		}
		args, decErr := decodeMCPBridgeArgs(rawArgs)
		if decErr != nil {
			ec := errcode.Wrap(errcode.InvalidParams, "invalid MCP tool arguments", decErr)
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}

		m.mu.Lock()
		b := m.bridge
		stopping := m.stopping
		m.mu.Unlock()
		if stopping || b == nil {
			ec := errcode.New(errcode.ServerShuttingDown, "server is shutting down")
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}

		res, err := b.CallTool(ctx, dt.ServerName, dt.RemoteName, args)
		if err != nil {
			var ec *errcode.Error
			if errors.As(err, &ec) {
				recordAuditError(ctx, ec)
				return errcodeToolResult(ec)
			}
			//Why: Preserve standard context cancellation errors from the MCP client reqCtx.
			recordAuditError(ctx, err)
			return nil, err
		}
		if res != nil && res.IsError {
			//Why: Record a typed upstream_error when the downstream MCP server returns a
			// CallToolResult with isError=true so audit logs classify it as upstream_error
			// rather than collapsing to internal_error while keeping res payload unchanged.
			recordAuditError(ctx, errcode.New(errcode.UpstreamError, "upstream MCP tool returned error"))
		}
		return res, nil
	}
}

func decodeMCPBridgeArgs(raw json.RawMessage) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing JSON content")
	}
	if out == nil {
		return map[string]any{}, nil
	}
	return out, nil
}

func buildMCPBridgeToolSpec(dt mcpbridge.DiscoveredTool, compactDescriptions bool) *sdkmcp.Tool {
	inSchema := dt.InputSchema
	if inSchema == nil {
		inSchema = json.RawMessage(`{"type":"object"}`)
	}
	return &sdkmcp.Tool{
		Name:         dt.ExposedName,
		Description:  mcpbridge.FormatDirectDescription(dt.Description, compactDescriptions),
		InputSchema:  inSchema,
		OutputSchema: dt.OutputSchema,
		Annotations:  dt.Annotations,
	}
}
