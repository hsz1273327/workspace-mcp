package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/sideload/customapi"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

const customAPISideloadModuleName = "custom_api_tools"

type customAPISideloadModule struct {
	mod   *customapi.Module
	authz *security.ClientAuthorizer
}

func hasEnabledCustomAPITools(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, t := range cfg.Sideload.CustomAPITools {
		if t.IsEnabled() {
			return true
		}
	}
	return false
}

func buildAutoSideloadModules(deps Dependencies, authz *security.ClientAuthorizer) ([]SideloadModule, error) {
	modules := make([]SideloadModule, 0, len(deps.SideloadModules)+2)
	hasCustomAPI := false
	hasMCPServers := false
	for _, m := range deps.SideloadModules {
		if m == nil {
			continue
		}
		switch m.Name() {
		case customAPISideloadModuleName:
			hasCustomAPI = true
		case mcpBridgeSideloadModuleName:
			hasMCPServers = true
		}
		modules = append(modules, m)
	}
	if !hasCustomAPI && hasEnabledCustomAPITools(deps.Config) {
		mod, err := newCustomAPISideloadModule(deps, authz)
		if err != nil {
			return nil, err
		}
		modules = append(modules, mod)
	}
	if !hasMCPServers && hasEnabledMCPServers(deps.Config) {
		modules = append(modules, newMCPBridgeSideloadModule(deps, authz))
	}
	return modules, nil
}

func newCustomAPISideloadModule(deps Dependencies, authz *security.ClientAuthorizer) (SideloadModule, error) {
	var acquireSlot func() (func(), error)
	if deps.Tasks != nil {
		//Why: Inject task.Manager.TryAcquireSyncSlot as a neutral closure so Layer 2
		// internal/sideload/customapi maintains zero dependency on internal/task.
		acquireSlot = deps.Tasks.TryAcquireSyncSlot
	}
	mod, err := customapi.NewModule(customapi.Options{
		Tools:           deps.Config.Sideload.CustomAPITools,
		AcquireSyncSlot: acquireSlot,
	})
	if err != nil {
		return nil, fmt.Errorf("initialize custom_api_tools module: %w", err)
	}
	return &customAPISideloadModule{
		mod:   mod,
		authz: authz,
	}, nil
}

func (m *customAPISideloadModule) Name() string {
	return customAPISideloadModuleName
}

func (m *customAPISideloadModule) Start(srv *sdkmcp.Server, _ *http.ServeMux) error {
	if srv == nil {
		return errors.New("MCP server is required to start custom_api_tools module")
	}
	for _, meta := range m.mod.Tools() {
		spec, err := buildCustomAPIToolSpec(meta)
		if err != nil {
			return fmt.Errorf("build MCP tool schema for %q: %w", meta.Name, err)
		}
		srv.AddTool(spec, m.makeToolHandler(meta))
	}
	return nil
}

func (m *customAPISideloadModule) StopAccepting() {
	if m != nil && m.mod != nil {
		m.mod.StopAccepting()
	}
}

func (m *customAPISideloadModule) CancelActive() {
	if m != nil && m.mod != nil {
		m.mod.CancelActive()
	}
}

func (m *customAPISideloadModule) Close(ctx context.Context) error {
	if m == nil || m.mod == nil {
		return nil
	}
	return m.mod.Close(ctx)
}

func (m *customAPISideloadModule) makeToolHandler(meta customapi.ToolMeta) sdkmcp.ToolHandler {
	return func(ctx context.Context, req *sdkmcp.CallToolRequest) (*sdkmcp.CallToolResult, error) {
		if !meta.AllReadOnly {
			//Why: Enforce domain-scoped AuthorizeSideloadWrite for write-capable custom API
			// tools on the Layer 3 MCP authz boundary (separate from errcode tool errors).
			if !m.authz.AuthorizeSideloadWrite(ctx, meta.Name) {
				markAuditDenied(ctx)
				clientID := security.OAuthClientIDFromContext(ctx)
				return nil, fmt.Errorf("%w: client %q is not permitted to invoke write sideload tool %q", errAccessDenied, clientID, meta.Name)
			}
		}

		var rawArgs json.RawMessage
		if req != nil && req.Params != nil {
			rawArgs = req.Params.Arguments
		}
		in, decErr := decodeCustomAPIInput(rawArgs)
		if decErr != nil {
			ec := errcode.Wrap(errcode.InvalidParams, "invalid custom API tool arguments", decErr)
			recordAuditError(ctx, ec)
			return errcodeToolResult(ec)
		}

		out, err := m.mod.Invoke(ctx, meta.Name, in)
		if err != nil {
			var ec *errcode.Error
			if errors.As(err, &ec) {
				recordAuditError(ctx, ec)
				return errcodeToolResult(ec)
			}
			//Why: Preserve standard context cancellation errors when the MCP client cancels
			// reqCtx instead of wrapping them as errcode or misclassifying as shutdown.
			recordAuditError(ctx, err)
			return nil, err
		}
		res, _, marshalErr := jsonToolResult(out)
		if marshalErr != nil {
			recordAuditError(ctx, marshalErr)
		}
		return res, marshalErr
	}
}

func decodeCustomAPIInput(raw json.RawMessage) (customapi.InvokeInput, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return customapi.InvokeInput{}, nil
	}
	var in customapi.InvokeInput
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return customapi.InvokeInput{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return customapi.InvokeInput{}, errors.New("unexpected trailing JSON content")
	}
	return in, nil
}

func buildCustomAPIToolSpec(meta customapi.ToolMeta) (*sdkmcp.Tool, error) {
	epNames := make([]string, 0, len(meta.Endpoints))
	epSummaries := make([]string, 0, len(meta.Endpoints))
	for _, ep := range meta.Endpoints {
		epNames = append(epNames, ep.Name)
		epSummaries = append(epSummaries, fmt.Sprintf("%s (%s %s)", ep.Name, ep.Method, ep.Path))
	}

	desc := strings.TrimSpace(meta.Description)
	epNote := "Endpoints: " + strings.Join(epSummaries, ", ")
	if desc == "" {
		desc = epNote
	} else {
		desc = desc + " | " + epNote
	}

	endpointProp := map[string]any{
		"type":        "string",
		"description": "Endpoint name to invoke (optional when the tool defines only one endpoint).",
		"enum":        epNames,
	}
	schemaObj := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"endpoint": endpointProp,
			"path_params": map[string]any{
				"type":                 "object",
				"description":          "Path template parameters (string key/value map).",
				"additionalProperties": map[string]any{"type": "string"},
			},
			"query": map[string]any{
				"type":        "object",
				"description": "Query string parameters (scalar or array of scalars).",
			},
			"body": map[string]any{
				"description": "JSON request payload (forbidden for GET/HEAD endpoints).",
			},
		},
	}
	if len(meta.Endpoints) > 1 {
		schemaObj["required"] = []string{"endpoint"}
	}
	rawSchema, err := json.Marshal(schemaObj)
	if err != nil {
		return nil, err
	}

	tool := &sdkmcp.Tool{
		Name:        meta.Name,
		Description: desc,
		InputSchema: json.RawMessage(rawSchema),
	}
	if meta.AllReadOnly {
		tool.Annotations = &sdkmcp.ToolAnnotations{ReadOnlyHint: true}
	}
	return tool, nil
}

// errcodeToolResult encodes a structured *errcode.Error into a canonical MCP
// CallToolResult{IsError: true} JSON payload per the v0.6.0 wire contract.
func errcodeToolResult(ec *errcode.Error) (*sdkmcp.CallToolResult, error) {
	return encodeErrcodeToolResult(ec, "", nil)
}

// errcodeToolResultWithSchemaHint encodes a structured *errcode.Error using the
// canonical MCP error envelope, attaching optional action and input_schema hints.
func errcodeToolResultWithSchemaHint(ec *errcode.Error, action string, inputSchema json.RawMessage) (*sdkmcp.CallToolResult, error) {
	return encodeErrcodeToolResult(ec, action, inputSchema)
}

func encodeErrcodeToolResult(ec *errcode.Error, action string, inputSchema json.RawMessage) (*sdkmcp.CallToolResult, error) {
	msg := ""
	code := errcode.ExecFailed
	if ec != nil {
		if ec.Code != "" {
			code = ec.Code
		}
		msg = ec.Message
		//Why: Never fall back to raw ec.Cause.Error() on the MCP wire boundary;
		// use the machine-readable code string when Message is omitted.
		if msg == "" {
			msg = string(code)
		}
	}
	payload := struct {
		ErrorCode   errcode.Code    `json:"error_code"`
		Message     string          `json:"message"`
		Action      string          `json:"action,omitempty"`
		InputSchema json.RawMessage `json:"input_schema,omitempty"`
	}{
		ErrorCode:   code,
		Message:     msg,
		Action:      action,
		InputSchema: inputSchema,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal errcode tool result: %w", err)
	}
	return &sdkmcp.CallToolResult{
		IsError: true,
		Content: []sdkmcp.Content{
			&sdkmcp.TextContent{Text: string(b)},
		},
	}, nil
}
