package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/mcpbridge"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const actionDescribeName = "describe"

type actionCallEnvelope struct {
	Action       string          `json:"action"`
	Arguments    json.RawMessage `json:"arguments,omitempty"`
	TargetAction string          `json:"target_action,omitempty"`
}

func buildMCPBridgeActionToolSpec(ds mcpbridge.DiscoveredServer) (*sdkmcp.Tool, error) {
	enumValues := make([]string, 0, len(ds.Actions)+1)
	for _, act := range ds.Actions {
		enumValues = append(enumValues, act.RemoteName)
	}
	enumValues = append(enumValues, actionDescribeName)

	schemaObj := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"action"},
		"properties": map[string]any{
			"action": map[string]any{
				"type":        "string",
				"enum":        enumValues,
				"description": `Action name to invoke, or "describe" to inspect authorized actions and schemas.`,
			},
			"arguments": map[string]any{
				"type":        "object",
				"description": `Arguments object forwarded to the upstream action when action != "describe".`,
			},
			"target_action": map[string]any{
				"type":        "string",
				"description": `Optional specific action name to inspect when action == "describe".`,
			},
		},
	}
	rawSchema, err := json.Marshal(schemaObj)
	if err != nil {
		return nil, err
	}
	return &sdkmcp.Tool{
		Name:        ds.ToolPrefix,
		Description: mcpbridge.FormatActionServerDescription(ds),
		InputSchema: json.RawMessage(rawSchema),
		Annotations: &sdkmcp.ToolAnnotations{ReadOnlyHint: ds.AllReadOnly},
	}, nil
}

func (m *mcpBridgeSideloadModule) actionListRewritingMiddleware(actionServers map[string]mcpbridge.DiscoveredServer) sdkmcp.Middleware {
	return func(next sdkmcp.MethodHandler) sdkmcp.MethodHandler {
		return func(ctx context.Context, method string, req sdkmcp.Request) (sdkmcp.Result, error) {
			if method != "tools/list" {
				return next(ctx, method, req)
			}
			res, err := next(ctx, method, req)
			if err != nil {
				return nil, err
			}
			listRes, ok := res.(*sdkmcp.ListToolsResult)
			if !ok || listRes == nil || len(listRes.Tools) == 0 {
				return res, nil
			}
			rewritten := make([]*sdkmcp.Tool, 0, len(listRes.Tools))
			for _, t := range listRes.Tools {
				if t == nil {
					continue
				}
				ds, isAction := actionServers[t.Name]
				if !isAction {
					rewritten = append(rewritten, t)
					continue
				}
				filteredDS, allowed := m.filterActionServerForCaller(ctx, ds)
				if !allowed {
					continue
				}
				spec, buildErr := buildMCPBridgeActionToolSpec(filteredDS)
				if buildErr != nil {
					return nil, fmt.Errorf("build caller-scoped action tool spec for %q: %w", ds.ToolPrefix, buildErr)
				}
				rewritten = append(rewritten, spec)
			}
			cloned := *listRes
			cloned.Tools = rewritten
			return &cloned, nil
		}
	}
}

func (m *mcpBridgeSideloadModule) filterActionServerForCaller(ctx context.Context, ds mcpbridge.DiscoveredServer) (mcpbridge.DiscoveredServer, bool) {
	allowed := make([]mcpbridge.DiscoveredTool, 0, len(ds.Actions))
	allReadOnly := true
	for _, act := range ds.Actions {
		if !m.authz.AuthorizeSideloadAction(ctx, act.ExposedName) {
			continue
		}
		if !act.ReadOnly {
			allReadOnly = false
		}
		allowed = append(allowed, act)
	}
	if len(allowed) == 0 {
		return mcpbridge.DiscoveredServer{}, false
	}
	filtered := ds
	filtered.Actions = allowed
	filtered.AllReadOnly = allReadOnly
	return filtered, true
}

func (m *mcpBridgeSideloadModule) makeActionToolHandler(ds mcpbridge.DiscoveredServer) sdkmcp.ToolHandler {
	actionMap := make(map[string]mcpbridge.DiscoveredTool, len(ds.Actions))
	for _, act := range ds.Actions {
		actionMap[act.RemoteName] = act
	}

	return func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		var rawArgs json.RawMessage
		if req != nil && req.Params != nil {
			rawArgs = req.Params.Arguments
		}
		env, err := decodeActionCallEnvelope(rawArgs)
		if err != nil {
			ec := errcode.Wrap(errcode.InvalidParams, "invalid action request envelope", err)
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}

		action := env.Action
		if strings.TrimSpace(action) == "" {
			ec := errcode.New(errcode.InvalidParams, "missing required action parameter")
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}

		if action == actionDescribeName {
			setAuditActionKey(ctx, ds.ToolPrefix+"/"+actionDescribeName)
			return m.handleActionDescribe(ctx, ds, actionMap, env.TargetAction)
		}

		dt, ok := actionMap[action]
		if !ok {
			ec := errcode.Newf(errcode.InvalidParams, "unknown action %q for tool %q", action, ds.ToolPrefix)
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}

		setAuditActionKey(ctx, dt.ExposedName)

		if !m.authz.AuthorizeSideloadAction(ctx, dt.ExposedName) {
			markAuditDenied(ctx)
			clientID := security.OAuthClientIDFromContext(ctx)
			return nil, fmt.Errorf("%w: client %q is not permitted to invoke action %q", errAccessDenied, clientID, dt.ExposedName)
		}
		if !dt.ReadOnly && !m.authz.AuthorizeSideloadWrite(ctx, dt.ExposedName) {
			markAuditDenied(ctx)
			clientID := security.OAuthClientIDFromContext(ctx)
			return nil, fmt.Errorf("%w: client %q is not permitted to invoke write sideload tool %q", errAccessDenied, clientID, dt.ExposedName)
		}

		args, decErr := decodeMCPBridgeArgs(env.Arguments)
		if decErr != nil {
			ec := errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("invalid arguments for action %q: %s", dt.RemoteName, decErr.Error()), decErr)
			recordAuditError(ctx, ec)
			return errcodeToolResultWithSchemaHint(ec, dt.RemoteName, dt.NormalizedInputSchema)
		}
		if dt.CompiledSchema != nil {
			if valErr := dt.CompiledSchema.Validate(normalizeBridgeArgsForSchema(args)); valErr != nil {
				ec := errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("arguments failed schema validation for action %q: %s", dt.RemoteName, valErr.Error()), valErr)
				recordAuditError(ctx, ec)
				return errcodeToolResultWithSchemaHint(ec, dt.RemoteName, dt.NormalizedInputSchema)
			}
		}

		if m.acquireSlot != nil {
			release, slotErr := m.acquireSlot()
			if slotErr != nil {
				var ec *errcode.Error
				if errors.As(slotErr, &ec) {
					recordAuditError(ctx, ec)
					return errcodeToolResult(ec)
				}
				ec = errcode.Wrap(errcode.QueueFull, "sync task slot unavailable", slotErr)
				recordAuditError(ctx, ec)
				return errcodeToolResult(ec)
			}
			defer release()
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

		res, callErr := b.CallTool(ctx, dt.ServerName, dt.RemoteName, args)
		if callErr != nil {
			var ec *errcode.Error
			if errors.As(callErr, &ec) {
				recordAuditError(ctx, ec)
				return errcodeToolResult(ec)
			}
			recordAuditError(ctx, callErr)
			return nil, callErr
		}
		if res != nil && res.IsError {
			//Why: Classify downstream MCP tool isError=true results as upstream_error in
			// audit logs while returning the unmodified downstream CallToolResult to callers.
			recordAuditError(ctx, errcode.New(errcode.UpstreamError, "upstream MCP tool returned error"))
		}
		return res, nil
	}
}

func (m *mcpBridgeSideloadModule) handleActionDescribe(
	ctx context.Context,
	ds mcpbridge.DiscoveredServer,
	actionMap map[string]mcpbridge.DiscoveredTool,
	targetAction string,
) (*sdkmcp.CallToolResult, error) {
	if targetAction != "" {
		dt, ok := actionMap[targetAction]
		if !ok {
			ec := errcode.Newf(errcode.InvalidParams, "unknown target_action %q for tool %q", targetAction, ds.ToolPrefix)
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}
		if !m.authz.AuthorizeSideloadAction(ctx, dt.ExposedName) {
			markAuditDenied(ctx)
			clientID := security.OAuthClientIDFromContext(ctx)
			return nil, fmt.Errorf("%w: client %q is not permitted to inspect action %q", errAccessDenied, clientID, dt.ExposedName)
		}
		payload := struct {
			Server      string          `json:"server"`
			Tool        string          `json:"tool"`
			Action      string          `json:"action"`
			ReadOnly    bool            `json:"read_only"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"input_schema"`
		}{
			Server:      ds.Name,
			Tool:        ds.ToolPrefix,
			Action:      dt.RemoteName,
			ReadOnly:    dt.ReadOnly,
			Description: dt.Description,
			InputSchema: dt.NormalizedInputSchema,
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, fmt.Errorf("marshal describe target_action payload: %w", err)
		}
		return &sdkmcp.CallToolResult{
			Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(b)}},
		}, nil
	}

	type actionSummaryItem struct {
		Name     string `json:"name"`
		ReadOnly bool   `json:"read_only"`
		Summary  string `json:"summary"`
	}
	items := make([]actionSummaryItem, 0, len(ds.Actions))
	for _, dt := range ds.Actions {
		if !m.authz.AuthorizeSideloadAction(ctx, dt.ExposedName) {
			continue
		}
		items = append(items, actionSummaryItem{
			Name:     dt.RemoteName,
			ReadOnly: dt.ReadOnly,
			Summary:  mcpbridge.FormatActionSummary(dt.Description),
		})
	}
	payload := struct {
		Server  string              `json:"server"`
		Tool    string              `json:"tool"`
		Actions []actionSummaryItem `json:"actions"`
	}{
		Server:  ds.Name,
		Tool:    ds.ToolPrefix,
		Actions: items,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal describe summary payload: %w", err)
	}
	return &sdkmcp.CallToolResult{
		Content: []sdkmcp.Content{&sdkmcp.TextContent{Text: string(b)}},
	}, nil
}

func decodeActionCallEnvelope(raw json.RawMessage) (actionCallEnvelope, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return actionCallEnvelope{}, nil
	}
	var env actionCallEnvelope
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return actionCallEnvelope{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return actionCallEnvelope{}, errors.New("unexpected trailing JSON content")
	}
	return env, nil
}

func normalizeBridgeArgsForSchema(v any) any {
	switch x := v.(type) {
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i
		}
		if f, err := x.Float64(); err == nil {
			return f
		}
		return string(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = normalizeBridgeArgsForSchema(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = normalizeBridgeArgsForSchema(val)
		}
		return out
	default:
		return v
	}
}
