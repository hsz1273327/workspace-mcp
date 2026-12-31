package config

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/netguard"
	"github.com/hsz1273327/workspace-mcp/internal/schema"
	"github.com/hsz1273327/workspace-mcp/internal/toolmeta"
)

const (
	maxBlenderTimeout      = 60 * time.Minute
	maxBlenderQueueWait    = 4 * time.Hour
	maxBlenderInputBytes   = 2 * 1024 * 1024 * 1024
	maxBlenderOutputBytes  = 500 * 1024 * 1024
	maxBlenderTotalBytes   = 1 * 1024 * 1024 * 1024
	maxComfyUITimeout      = 60 * time.Minute
	minComfyUIPollInterval = 500 * time.Millisecond
	maxComfyUIPollInterval = 30 * time.Second
	maxComfyUIArtifact     = 200 * 1024 * 1024
	maxComfyUITotalBytes   = 1 * 1024 * 1024 * 1024
	maxCustomAPITimeout    = 5 * time.Minute
	maxCustomAPIReqBytes   = 5 * 1024 * 1024
	maxCustomAPIRespBytes  = 10 * 1024 * 1024
	maxMCPServerTimeout    = 5 * time.Minute
)

func validateBlenderConfig(b BlenderConfig, exec ExecutionConfig, workspaceRoot string, assets AssetsConfig) error {
	if b.Timeout.Duration <= 0 || b.Timeout.Duration > maxBlenderTimeout {
		return fmt.Errorf("sideload.blender.timeout must be in (0, %s]", maxBlenderTimeout)
	}
	if b.QueueWaitTimeout.Duration <= 0 || b.QueueWaitTimeout.Duration > maxBlenderQueueWait {
		return fmt.Errorf("sideload.blender.queue_wait_timeout must be in (0, %s]", maxBlenderQueueWait)
	}
	if b.MaxQueueDepth < 1 || b.MaxQueueDepth > 32 {
		return errors.New("sideload.blender.max_queue_depth must be in [1, 32]")
	}
	if b.MaxInputBytes <= 0 || b.MaxInputBytes > maxBlenderInputBytes {
		return errors.New("sideload.blender.max_input_bytes must be in (0, 2 GiB]")
	}
	if b.MaxOutputBytes <= 0 || b.MaxOutputBytes > maxBlenderOutputBytes {
		return errors.New("sideload.blender.max_output_bytes must be in (0, 500 MiB]")
	}
	if b.MaxArtifacts < 1 || b.MaxArtifacts > 64 {
		return errors.New("sideload.blender.max_artifacts must be in [1, 64]")
	}
	if b.MaxTotalOutputBytes <= 0 || b.MaxTotalOutputBytes > maxBlenderTotalBytes {
		return errors.New("sideload.blender.max_total_output_bytes must be in (0, 1 GiB]")
	}
	if err := validateEnvVarName(b.AuthTokenEnv, "sideload.blender.auth_token_env", false); err != nil {
		return err
	}
	if b.AuthHeader != "" {
		//Why: Validate raw untrimmed auth_header so leading/trailing whitespace or CR/LF
		// cannot bypass netguard.ValidateSecretHeaderName and enter the sealed plan.
		if err := validateSingleLineNoNull(b.AuthHeader, "sideload.blender.auth_header"); err != nil {
			return err
		}
		if strings.TrimSpace(b.AuthHeader) != b.AuthHeader {
			return fmt.Errorf("invalid sideload.blender.auth_header %q: leading/trailing whitespace is forbidden", b.AuthHeader)
		}
		if err := netguard.ValidateSecretHeaderName(b.AuthHeader); err != nil {
			return fmt.Errorf("invalid sideload.blender.auth_header %q: %w", b.AuthHeader, err)
		}
		if strings.TrimSpace(b.AuthTokenEnv) == "" {
			return errors.New("sideload.blender.auth_token_env is required when sideload.blender.auth_header is set")
		}
	}
	for _, envName := range b.AllowedEnv {
		if err := validateBlenderAllowedEnv(envName); err != nil {
			return err
		}
	}

	if b.Endpoint != "" {
		//Why: Validate raw untrimmed endpoint before checking emptiness so whitespace-only
		// or CR/LF-padded values fail closed instead of leaking into the sealed plan.
		if err := validateSingleLineNoNull(b.Endpoint, "sideload.blender.endpoint"); err != nil {
			return err
		}
		if strings.TrimSpace(b.Endpoint) != b.Endpoint {
			return fmt.Errorf("invalid sideload.blender.endpoint %q: leading/trailing whitespace is forbidden", b.Endpoint)
		}
	}
	endpoint := b.Endpoint
	binary := strings.TrimSpace(b.Binary)
	if endpoint != "" && binary != "" {
		return errors.New("sideload.blender.endpoint and sideload.blender.binary are mutually exclusive")
	}
	if endpoint == "" && binary == "" {
		return nil
	}
	if endpoint != "" {
		if _, err := netguard.ValidateSideloadBaseURL(endpoint, b.AllowPrivateDNS); err != nil {
			return fmt.Errorf("invalid sideload.blender.endpoint: %w", err)
		}
		if len(b.AllowedEnv) > 0 {
			return errors.New("sideload.blender.allowed_env is only valid in local binary mode")
		}
	}
	if binary != "" {
		if err := validateSingleLineNoNull(b.Binary, "sideload.blender.binary"); err != nil {
			return err
		}
		if strings.HasPrefix(binary, "-") {
			return fmt.Errorf("invalid sideload.blender.binary %q", b.Binary)
		}
		if !filepath.IsAbs(binary) && strings.ContainsAny(binary, "/\\") {
			return fmt.Errorf("sideload.blender.binary %q must be an absolute path or bare command name", b.Binary)
		}
		if filepath.IsAbs(binary) {
			if err := checkDisjointFromWorkspaceAndAssets(binary, "sideload.blender.binary", workspaceRoot, assets); err != nil {
				return err
			}
		}
	}
	if b.QueueWaitTimeout.Duration+b.Timeout.Duration > exec.MaxBGTimeout.Duration {
		return fmt.Errorf("sideload.blender.queue_wait_timeout + timeout (%s) exceeds execution.max_bg_timeout (%s)",
			b.QueueWaitTimeout.Duration+b.Timeout.Duration, exec.MaxBGTimeout.Duration)
	}
	return nil
}

func validateBlenderAllowedEnv(raw string) error {
	if err := validateEnvVarName(raw, "sideload.blender.allowed_env", true); err != nil {
		return err
	}
	upper := strings.ToUpper(raw)
	for _, exact := range []string{
		"HOME", "TMPDIR", "TEMP", "TMP", "PATH", "SHELL", "IFS", "ENV", "BASH_ENV",
		"GCONV_PATH", "LOCPATH", "HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "ALL_PROXY", "NO_PROXY",
	} {
		if upper == exact {
			return fmt.Errorf("sideload.blender.allowed_env forbids %q", raw)
		}
	}
	for _, prefix := range []string{"LD_", "DYLD_", "PYTHON", "BLENDER_", "XDG_"} {
		if strings.HasPrefix(upper, prefix) {
			return fmt.Errorf("sideload.blender.allowed_env forbids %q (prefix %s)", raw, prefix)
		}
	}
	for _, token := range []string{"TOKEN", "SECRET", "KEY", "PASSWORD", "CREDENTIAL"} {
		if strings.Contains(upper, token) {
			return fmt.Errorf("sideload.blender.allowed_env forbids secret-like variable %q", raw)
		}
	}
	return nil
}

func validateComfyUIConfig(c ComfyUIConfig, exec ExecutionConfig, workspaceRoot string, assets AssetsConfig) error {
	if c.Timeout.Duration <= 0 || c.Timeout.Duration > maxComfyUITimeout {
		return fmt.Errorf("sideload.comfyui.timeout must be in (0, %s]", maxComfyUITimeout)
	}
	if c.PollInterval.Duration < minComfyUIPollInterval || c.PollInterval.Duration > maxComfyUIPollInterval {
		return fmt.Errorf("sideload.comfyui.poll_interval must be in [%s, %s]", minComfyUIPollInterval, maxComfyUIPollInterval)
	}
	if c.MaxConcurrent < 1 || c.MaxConcurrent > 16 {
		return errors.New("sideload.comfyui.max_concurrent must be in [1, 16]")
	}
	if c.MaxArtifactBytes <= 0 || c.MaxArtifactBytes > maxComfyUIArtifact {
		return errors.New("sideload.comfyui.max_artifact_bytes must be in (0, 200 MiB]")
	}
	if c.MaxArtifacts < 1 || c.MaxArtifacts > 64 {
		return errors.New("sideload.comfyui.max_artifacts must be in [1, 64]")
	}
	if c.MaxTotalArtifactBytes <= 0 || c.MaxTotalArtifactBytes > maxComfyUITotalBytes {
		return errors.New("sideload.comfyui.max_total_artifact_bytes must be in (0, 1 GiB]")
	}
	if len(c.HeadersEnv) > 0 {
		normHeaders, err := netguard.NormalizeHeaderMap(c.HeadersEnv, netguard.ValidateSecretHeaderName)
		if err != nil {
			return fmt.Errorf("invalid sideload.comfyui.headers_env: %w", err)
		}
		for hdr, envName := range normHeaders {
			if err := validateEnvVarName(envName, fmt.Sprintf("sideload.comfyui.headers_env[%q]", hdr), true); err != nil {
				return err
			}
		}
	}
	wfDir := strings.TrimSpace(c.WorkflowsDir)
	if wfDir != "" {
		if err := validateSingleLineNoNull(c.WorkflowsDir, "sideload.comfyui.workflows_dir"); err != nil {
			return err
		}
		if !filepath.IsAbs(wfDir) {
			return fmt.Errorf("sideload.comfyui.workflows_dir %q must be an absolute path", c.WorkflowsDir)
		}
		if err := checkDisjointFromWorkspaceAndAssets(wfDir, "sideload.comfyui.workflows_dir", workspaceRoot, assets); err != nil {
			return err
		}
	}
	if c.URL == "" {
		return nil
	}
	//Why: Validate raw untrimmed comfyui.url so whitespace/CR/LF cannot bypass netguard checks.
	if err := validateSingleLineNoNull(c.URL, "sideload.comfyui.url"); err != nil {
		return err
	}
	if strings.TrimSpace(c.URL) != c.URL {
		return fmt.Errorf("invalid sideload.comfyui.url %q: leading/trailing whitespace is forbidden", c.URL)
	}
	if _, err := netguard.ValidateSideloadBaseURL(c.URL, c.AllowPrivateDNS); err != nil {
		return fmt.Errorf("invalid sideload.comfyui.url: %w", err)
	}
	if wfDir == "" {
		return errors.New("sideload.comfyui.workflows_dir is required when sideload.comfyui.url is configured")
	}
	if c.Timeout.Duration > exec.MaxBGTimeout.Duration {
		return fmt.Errorf("sideload.comfyui.timeout (%s) exceeds execution.max_bg_timeout (%s)",
			c.Timeout.Duration, exec.MaxBGTimeout.Duration)
	}
	return nil
}

func checkDisjointFromWorkspaceAndAssets(path, field, workspaceRoot string, assets AssetsConfig) error {
	if ws := strings.TrimSpace(workspaceRoot); ws != "" && pathsOverlap(path, ws) {
		return fmt.Errorf("%s %q must not overlap workspace.root %q", field, path, workspaceRoot)
	}
	if in := strings.TrimSpace(assets.InboxDir); in != "" && pathsOverlap(path, in) {
		return fmt.Errorf("%s %q must not overlap sideload.assets.inbox_dir %q", field, path, assets.InboxDir)
	}
	if out := strings.TrimSpace(assets.OutboxDir); out != "" && pathsOverlap(path, out) {
		return fmt.Errorf("%s %q must not overlap sideload.assets.outbox_dir %q", field, path, assets.OutboxDir)
	}
	return nil
}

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

func validateMCPServers(servers []MCPServerConfig, srv ServerConfig) error {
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
