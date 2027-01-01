package config

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/schema"
	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

const (
	maxCustomAPITimeout    = 5 * time.Minute
	maxCustomAPIReqBytes   = 5 * 1024 * 1024
	maxCustomAPIRespBytes  = 10 * 1024 * 1024
	maxMCPServerTimeout    = 5 * time.Minute
)

func validateCustomAPITools(tools []CustomAPIToolConfig, srv ServerConfig) ([]toolmeta.ToolSpec, map[string]SideloadToolFacts, error) {
	specs := make([]toolmeta.ToolSpec, 0, len(tools))
	facts := make(map[string]SideloadToolFacts, len(tools))
	for idx, t := range tools {
		prefix := fmt.Sprintf("sideload.custom_api_tools[%d]", idx)
		if err := toolmeta.ValidateToolName(t.ToolName); err != nil {
			return nil, nil, fmt.Errorf("%s.tool_name: %w", prefix, err)
		}
		prefix = fmt.Sprintf("sideload.custom_api_tools[%q]", t.ToolName)
		if _, err := netguard.ValidateSideloadBaseURL(t.URL, t.AllowPrivateDNS); err != nil {
			return nil, nil, fmt.Errorf("%s.url: %w", prefix, err)
		}
		if t.Timeout.Duration <= 0 || t.Timeout.Duration > maxCustomAPITimeout {
			return nil, nil, fmt.Errorf("%s.timeout must be in (0, %s]", prefix, maxCustomAPITimeout)
		}
		//Why: Enforce timeout + 1s <= server.write_timeout for all declared custom_api_tools
		// (including disabled entries) so Stage A fails closed on invalid timeout contracts.
		if srv.WriteTimeout.Duration > 0 && t.Timeout.Duration+time.Second > srv.WriteTimeout.Duration {
			return nil, nil, fmt.Errorf("%s.timeout + 1s (%s) exceeds server.write_timeout (%s)",
				prefix, t.Timeout.Duration+time.Second, srv.WriteTimeout.Duration)
		}
		if t.MaxRequestBytes <= 0 || t.MaxRequestBytes > maxCustomAPIReqBytes {
			return nil, nil, fmt.Errorf("%s.max_request_bytes must be in (0, 5 MiB]", prefix)
		}
		if t.MaxResponseBytes <= 0 || t.MaxResponseBytes > maxCustomAPIRespBytes {
			return nil, nil, fmt.Errorf("%s.max_response_bytes must be in (0, 10 MiB]", prefix)
		}
		if t.MaxConcurrent < 1 || t.MaxConcurrent > 32 {
			return nil, nil, fmt.Errorf("%s.max_concurrent must be in [1, 32]", prefix)
		}
		if len(t.Endpoints) == 0 {
			return nil, nil, fmt.Errorf("%s.endpoints must contain at least one endpoint", prefix)
		}

		allReadOnly, methods, hasSecretHeaders, err := validateCustomAPIEndpoints(t.Endpoints, prefix)
		if err != nil {
			return nil, nil, err
		}
		access := toolmeta.AccessWrite
		if allReadOnly {
			access = toolmeta.AccessReadOnly
		}
		specs = append(specs, toolmeta.ToolSpec{
			Name:   t.ToolName,
			Domain: toolmeta.DomainSideload,
			Access: access,
			Gate:   toolmeta.GateCustomAPI,
		})
		facts[t.ToolName] = SideloadToolFacts{
			BaseURL:          strings.TrimSpace(t.URL),
			Methods:          methods,
			HasSecretHeaders: hasSecretHeaders,
			AllowPrivateDNS:  t.AllowPrivateDNS,
			IsCustomAPI:      true,
		}
	}
	return specs, facts, nil
}

func validateCustomAPIEndpoints(endpoints []CustomAPIEndpointConfig, toolPrefix string) (bool, []string, bool, error) {
	seenNames := make(map[string]struct{}, len(endpoints))
	methodSet := make(map[string]struct{}, len(endpoints))
	allReadOnly := true
	hasSecretHeaders := false

	for idx, ep := range endpoints {
		epName := strings.TrimSpace(ep.Name)
		if epName == "" || epName != ep.Name || strings.ContainsAny(epName, " \t\r\n\x00") {
			return false, nil, false, fmt.Errorf("%s.endpoints[%d].name %q must be a non-empty identifier without whitespace", toolPrefix, idx, ep.Name)
		}
		if _, dup := seenNames[epName]; dup {
			return false, nil, false, fmt.Errorf("%s has duplicate endpoint name %q", toolPrefix, epName)
		}
		seenNames[epName] = struct{}{}
		epPrefix := fmt.Sprintf("%s.endpoints[%q]", toolPrefix, epName)

		if err := netguard.ValidateEndpointPath(ep.Path); err != nil {
			return false, nil, false, fmt.Errorf("%s.path: %w", epPrefix, err)
		}
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		switch method {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
		default:
			return false, nil, false, fmt.Errorf("%s.method %q must be one of GET, HEAD, POST, PUT, PATCH, DELETE", epPrefix, ep.Method)
		}
		methodSet[method] = struct{}{}

		if (method == "PUT" || method == "PATCH" || method == "DELETE") && ep.ReadOnly != nil && *ep.ReadOnly {
			return false, nil, false, fmt.Errorf("%s.read_only cannot be true for method %s", epPrefix, method)
		}
		effRO := method == "GET" || method == "HEAD"
		if ep.ReadOnly != nil {
			effRO = *ep.ReadOnly
		}
		if !effRO {
			allReadOnly = false
		}

		normStatic, err := netguard.NormalizeHeaderMap(ep.Headers, netguard.ValidateStaticHeaderName)
		if err != nil {
			return false, nil, false, fmt.Errorf("%s.headers: %w", epPrefix, err)
		}
		for k, v := range normStatic {
			if err := netguard.ValidateHeaderValue(v); err != nil {
				return false, nil, false, fmt.Errorf("%s.headers[%q]: %w", epPrefix, k, err)
			}
		}
		normSecret, err := netguard.NormalizeHeaderMap(ep.HeadersEnv, netguard.ValidateSecretHeaderName)
		if err != nil {
			return false, nil, false, fmt.Errorf("%s.headers_env: %w", epPrefix, err)
		}
		for k, envName := range normSecret {
			if err := validateEnvVarName(envName, fmt.Sprintf("%s.headers_env[%q]", epPrefix, k), true); err != nil {
				return false, nil, false, err
			}
			for sk := range normStatic {
				if strings.EqualFold(sk, k) {
					return false, nil, false, fmt.Errorf("%s header %q cannot appear in both headers and headers_env", epPrefix, k)
				}
			}
			hasSecretHeaders = true
		}

		if err := validateEndpointSchemas(ep, epPrefix); err != nil {
			return false, nil, false, err
		}
	}

	methods := make([]string, 0, len(methodSet))
	for m := range methodSet {
		methods = append(methods, m)
	}
	sort.Strings(methods)
	return allReadOnly, methods, hasSecretHeaders, nil
}

func validateEndpointSchemas(ep CustomAPIEndpointConfig, epPrefix string) error {
	for _, pair := range []struct {
		name string
		raw  []byte
		hint bool
	}{
		{"path_schema", ep.PathSchema, false},
		{"query_schema", ep.QuerySchema, false},
		{"body_schema", ep.BodySchema, false},
		{"response_schema", ep.ResponseSchema, true},
	} {
		if len(bytes.TrimSpace(pair.raw)) == 0 {
			continue
		}
		var err error
		if pair.hint {
			_, err = schema.CompileHintOnly(pair.raw)
		} else {
			_, err = schema.Compile(pair.raw)
		}
		if err != nil {
			return fmt.Errorf("%s.%s: %w", epPrefix, pair.name, err)
		}
	}
	return nil
}

func validateMCPServers(servers []MCPServerConfig, srv ServerConfig, staticCatalog *toolmeta.Catalog) error {
	seenNames := make(map[string]struct{}, len(servers))
	seenPrefixes := make(map[string]struct{}, len(servers))
	for idx, s := range servers {
		prefix := fmt.Sprintf("sideload.mcp_servers[%d]", idx)
		if err := toolmeta.ValidateToolName(s.Name); err != nil {
			return fmt.Errorf("%s.name: %w", prefix, err)
		}
		if _, dup := seenNames[s.Name]; dup {
			return fmt.Errorf("sideload.mcp_servers has duplicate name %q", s.Name)
		}
		seenNames[s.Name] = struct{}{}
		prefix = fmt.Sprintf("sideload.mcp_servers[%q]", s.Name)

		switch s.ExposeMode {
		case "", MCPExposeModeDirect, MCPExposeModeAction:
		default:
			return fmt.Errorf("%s.expose_mode %q must be %q or %q", prefix, s.ExposeMode, MCPExposeModeDirect, MCPExposeModeAction)
		}

		effPrefix := s.ToolPrefix
		if effPrefix == "" {
			effPrefix = s.Name
		}
		if err := validateMCPToolPrefix(effPrefix); err != nil {
			return fmt.Errorf("%s.tool_prefix: %w", prefix, err)
		}
		if _, dup := seenPrefixes[effPrefix]; dup {
			return fmt.Errorf("%s effective tool_prefix %q collides with another server", prefix, effPrefix)
		}
		seenPrefixes[effPrefix] = struct{}{}

		if s.EffectiveExposeMode() == MCPExposeModeAction {
			if err := toolmeta.ValidateToolName(effPrefix); err != nil {
				return fmt.Errorf("%s effective tool_prefix %q in action mode: %w", prefix, effPrefix, err)
			}
			if staticCatalog != nil && staticCatalog.Contains(effPrefix) {
				return fmt.Errorf("%s effective tool_prefix %q in action mode collides with an existing built-in or custom_api_tools name", prefix, effPrefix)
			}
		}

		//Why: Validate raw untrimmed URL so whitespace/CR/LF cannot bypass netguard checks.
		if err := validateSingleLineNoNull(s.URL, prefix+".url"); err != nil {
			return err
		}
		if strings.TrimSpace(s.URL) != s.URL {
			return fmt.Errorf("%s.url %q: leading/trailing whitespace is forbidden", prefix, s.URL)
		}
		if _, err := netguard.ValidateSideloadBaseURL(s.URL, s.AllowPrivateDNS); err != nil {
			return fmt.Errorf("%s.url: %w", prefix, err)
		}
		if s.Timeout.Duration <= 0 || s.Timeout.Duration > maxMCPServerTimeout {
			return fmt.Errorf("%s.timeout must be in (0, %s]", prefix, maxMCPServerTimeout)
		}
		if srv.WriteTimeout.Duration > 0 && s.Timeout.Duration+time.Second > srv.WriteTimeout.Duration {
			return fmt.Errorf("%s.timeout + 1s (%s) exceeds server.write_timeout (%s)",
				prefix, s.Timeout.Duration+time.Second, srv.WriteTimeout.Duration)
		}
		if s.MaxConcurrent < 1 || s.MaxConcurrent > 32 {
			return fmt.Errorf("%s.max_concurrent must be in [1, 32]", prefix)
		}

		normStatic, err := netguard.NormalizeHeaderMap(s.Headers, netguard.ValidateStaticHeaderName)
		if err != nil {
			return fmt.Errorf("%s.headers: %w", prefix, err)
		}
		for k, v := range normStatic {
			if err := netguard.ValidateHeaderValue(v); err != nil {
				return fmt.Errorf("%s.headers[%q]: %w", prefix, k, err)
			}
		}
		normSecret, err := netguard.NormalizeHeaderMap(s.HeadersEnv, netguard.ValidateSecretHeaderName)
		if err != nil {
			return fmt.Errorf("%s.headers_env: %w", prefix, err)
		}
		for k, envName := range normSecret {
			if err := validateEnvVarName(envName, fmt.Sprintf("%s.headers_env[%q]", prefix, k), true); err != nil {
				return err
			}
			for sk := range normStatic {
				if strings.EqualFold(sk, k) {
					return fmt.Errorf("%s header %q cannot appear in both headers and headers_env", prefix, k)
				}
			}
		}
		if err := validateMCPToolList(s.AllowedTools, prefix+".allowed_tools"); err != nil {
			return err
		}
		if err := validateMCPToolList(s.ReadOnlyTools, prefix+".read_only_tools"); err != nil {
			return err
		}
		if len(s.AllowedTools) > 0 && len(s.ReadOnlyTools) > 0 {
			allowSet := make(map[string]struct{}, len(s.AllowedTools))
			for _, name := range s.AllowedTools {
				allowSet[name] = struct{}{}
			}
			for _, ro := range s.ReadOnlyTools {
				if _, ok := allowSet[ro]; !ok {
					return fmt.Errorf("%s.read_only_tools entry %q must be present in allowed_tools when allowed_tools is non-empty", prefix, ro)
				}
			}
		}
	}
	return nil
}

func validateMCPToolPrefix(p string) error {
	if len(p) < 1 || len(p) > 32 || p[0] < 'a' || p[0] > 'z' {
		return fmt.Errorf("invalid tool prefix %q: must match ^[a-z][a-z0-9_]{0,31}$", p)
	}
	for i := 1; i < len(p); i++ {
		c := p[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			continue
		}
		return fmt.Errorf("invalid tool prefix %q: must match ^[a-z][a-z0-9_]{0,31}$", p)
	}
	return nil
}

func validateMCPToolList(list []string, field string) error {
	seen := make(map[string]struct{}, len(list))
	for i, raw := range list {
		if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, " \t\r\n\x00") {
			return fmt.Errorf("%s[%d] %q must be a non-empty tool identifier without whitespace", field, i, raw)
		}
		if _, dup := seen[raw]; dup {
			return fmt.Errorf("%s contains duplicate tool name %q", field, raw)
		}
		seen[raw] = struct{}{}
	}
	return nil
}
