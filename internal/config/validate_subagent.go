package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func validateSubagentConfig(s SubagentConfig, srv ServerConfig, workspaceRoot string) error {
	if s.DefaultTimeout.Duration <= 0 || s.MaxTimeout.Duration <= 0 {
		return errors.New("subagent timeouts must be positive")
	}
	if s.DefaultTimeout.Duration > s.MaxTimeout.Duration {
		return errors.New("subagent.default_timeout cannot exceed subagent.max_timeout")
	}
	if s.IdleTTL.Duration < 0 {
		return errors.New("subagent.idle_ttl cannot be negative")
	}
	if s.ReviewMaxDiffBytes < 0 || s.ReviewMaxDiffBytes > MaxReviewMaxDiffBytes {
		return fmt.Errorf("subagent.review_max_diff_bytes must be between 0 and %d", MaxReviewMaxDiffBytes)
	}
	if err := validateEnvVarName(s.ReviewHTTP.BearerTokenEnv, "subagent.review_http.bearer_token_env", false); err != nil {
		return err
	}
	execPrefer := strings.ToLower(strings.TrimSpace(s.DispatchExecModePrefer))
	if execPrefer != "" && execPrefer != "subagent" && execPrefer != "devcontainer" {
		return fmt.Errorf("invalid subagent.dispatch_exec_mode_prefer %q (must be \"subagent\" or \"devcontainer\")", s.DispatchExecModePrefer)
	}
	for roleName, role := range s.Roles {
		if err := validateSubagentRoleConfig(roleName, role, s.MaxTimeout.Duration); err != nil {
			return err
		}
	}
	for _, envName := range s.APIKeyEnvs {
		if err := validateEnvVarName(envName, "subagent.api_key_envs", true); err != nil {
			return err
		}
	}

	if !s.Enabled {
		if s.ReviewHTTP.Enabled {
			return errors.New("subagent.enabled must be true when subagent.review_http.enabled is true")
		}
		return nil
	}

	backend := strings.ToLower(strings.TrimSpace(s.Backend))
	if backend == "" {
		backend = "pi"
	}
	if backend != "pi" {
		return fmt.Errorf("invalid subagent.backend %q (supported: pi)", s.Backend)
	}

	rt := strings.ToLower(strings.TrimSpace(s.Runtime))
	if rt == "" {
		rt = "docker"
	}
	switch rt {
	case "docker":
		img := strings.TrimSpace(s.DockerImage)
		if img == "" {
			return errors.New("subagent.docker_image is required when subagent.runtime is \"docker\"")
		}
		if strings.HasPrefix(img, "-") || strings.ContainsAny(img, " \t\r\n\x00") {
			return fmt.Errorf("invalid subagent.docker_image %q", s.DockerImage)
		}
		if db := strings.TrimSpace(s.DockerBinary); db != "" {
			if strings.HasPrefix(db, "-") || strings.ContainsAny(db, "\r\n\x00") {
				return fmt.Errorf("invalid subagent.docker_binary %q", s.DockerBinary)
			}
		}
		if s.Container.PidsLimit < 0 {
			return fmt.Errorf("subagent.container.pids_limit cannot be negative (%d)", s.Container.PidsLimit)
		}
		if mem := strings.TrimSpace(s.Container.Memory); mem != "" {
			if strings.HasPrefix(mem, "-") || strings.ContainsAny(mem, " \t\r\n\x00") {
				return fmt.Errorf("invalid subagent.container.memory %q", s.Container.Memory)
			}
		}
		if cpus := strings.TrimSpace(s.Container.CPUs); cpus != "" {
			if strings.HasPrefix(cpus, "-") || strings.ContainsAny(cpus, " \t\r\n\x00") {
				return fmt.Errorf("invalid subagent.container.cpus %q", s.Container.CPUs)
			}
		}
		if cn := strings.TrimSpace(s.Container.NamePrefix); cn != "" {
			if strings.HasPrefix(cn, "-") || strings.ContainsAny(cn, " /\\\t\r\n\x00") {
				return fmt.Errorf("invalid subagent.container.name_prefix %q", s.Container.NamePrefix)
			}
		}
		if bin := strings.TrimSpace(s.Binary); bin != "" {
			if strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\r\n\x00") {
				return fmt.Errorf("invalid subagent.binary %q", s.Binary)
			}
		}
	case "direct":
		bin := strings.TrimSpace(s.Binary)
		if bin == "" {
			return errors.New("subagent.binary is required when subagent.runtime is \"direct\"")
		}
		if strings.HasPrefix(bin, "-") || strings.ContainsAny(bin, "\r\n\x00") {
			return fmt.Errorf("invalid subagent.binary %q", s.Binary)
		}
		if !filepath.IsAbs(bin) && strings.ContainsAny(bin, "/\\") {
			return fmt.Errorf("subagent.binary %q must be an absolute path or a bare command name when subagent.runtime is \"direct\"", s.Binary)
		}
	default:
		return fmt.Errorf("invalid subagent.runtime %q (must be docker or direct)", s.Runtime)
	}

	for _, pair := range [][2]string{
		{s.Model, "subagent.model"},
		{s.LLMProvider, "subagent.llm_provider"},
		{s.ReviewModel, "subagent.review_model"},
		{s.ReviewLLMProvider, "subagent.review_llm_provider"},
		{s.SessionDir, "subagent.session_dir"},
	} {
		if err := validateSingleLineNoNull(pair[0], pair[1]); err != nil {
			return err
		}
	}
	if sd := strings.TrimSpace(s.SessionDir); sd != "" {
		if !filepath.IsAbs(sd) {
			return fmt.Errorf("subagent.session_dir %q must be an absolute path", s.SessionDir)
		}
		if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(sd, workspaceRoot) {
			return fmt.Errorf("subagent.session_dir %q must not overlap workspace.root %q", s.SessionDir, workspaceRoot)
		}
	}
	if strings.ContainsRune(s.ReviewPrompt, '\x00') {
		return errors.New("subagent.review_prompt contains NUL byte")
	}
	if strings.ContainsRune(s.FullReviewPrompt, '\x00') {
		return errors.New("subagent.full_review_prompt contains NUL byte")
	}
	if err := validateSingleLineNoNull(s.ReviewPromptFile, "subagent.review_prompt_file"); err != nil {
		return err
	}
	if err := validateSingleLineNoNull(s.FullReviewPromptFile, "subagent.full_review_prompt_file"); err != nil {
		return err
	}
	if rpf := strings.TrimSpace(s.ReviewPromptFile); rpf != "" {
		if !filepath.IsAbs(rpf) {
			return fmt.Errorf("subagent.review_prompt_file %q must be an absolute path", s.ReviewPromptFile)
		}
		if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(rpf, workspaceRoot) {
			return fmt.Errorf("subagent.review_prompt_file %q must not overlap workspace.root %q", s.ReviewPromptFile, workspaceRoot)
		}
		if strings.TrimSpace(s.ReviewPrompt) != "" {
			return errors.New("subagent.review_prompt and subagent.review_prompt_file are mutually exclusive")
		}
	}
	if frpf := strings.TrimSpace(s.FullReviewPromptFile); frpf != "" {
		if !filepath.IsAbs(frpf) {
			return fmt.Errorf("subagent.full_review_prompt_file %q must be an absolute path", s.FullReviewPromptFile)
		}
		if strings.TrimSpace(workspaceRoot) != "" && pathsOverlap(frpf, workspaceRoot) {
			return fmt.Errorf("subagent.full_review_prompt_file %q must not overlap workspace.root %q", s.FullReviewPromptFile, workspaceRoot)
		}
		if strings.TrimSpace(s.FullReviewPrompt) != "" {
			return errors.New("subagent.full_review_prompt and subagent.full_review_prompt_file are mutually exclusive")
		}
	}

	if !s.ReviewEnabled && !s.DispatchEnabled && !s.ReviewHTTP.Enabled {
		return errors.New("subagent.enabled=true requires at least one of review_enabled, dispatch_enabled, or review_http.enabled")
	}

	if s.ReviewHTTP.Enabled {
		if err := validateEnvVarName(s.ReviewHTTP.BearerTokenEnv, "subagent.review_http.bearer_token_env", true); err != nil {
			return err
		}
		path := strings.TrimSpace(s.ReviewHTTP.Path)
		if path == "" {
			path = "/v1/review"
		}
		if path == "/" {
			return fmt.Errorf("subagent.review_http.path %q cannot be the root path /", s.ReviewHTTP.Path)
		}
		if !isCleanEndpointPath(path, false) {
			return fmt.Errorf("invalid subagent.review_http.path %q (must be a clean non-root path starting with '/')", s.ReviewHTTP.Path)
		}
		if err := validateReviewHTTPPathConflict(path, srv); err != nil {
			return err
		}
		if s.ReviewHTTP.MaxConcurrent < 0 {
			return fmt.Errorf("subagent.review_http.max_concurrent cannot be negative (%d)", s.ReviewHTTP.MaxConcurrent)
		}
		if s.ReviewHTTP.RateLimitPerMin < 0 {
			return fmt.Errorf("subagent.review_http.rate_limit_per_min cannot be negative (%d)", s.ReviewHTTP.RateLimitPerMin)
		}
	}
	return nil
}

func validateReviewHTTPPathConflict(rawPath string, srv ServerConfig) error {
	path := strings.TrimSpace(rawPath)
	if path == "/" {
		return fmt.Errorf("subagent.review_http.path %q cannot be the root path /", rawPath)
	}
	norm := strings.TrimRight(path, "/")

	mcpPath := strings.TrimSpace(srv.MCPPath)
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}
	mcpNorm := strings.TrimRight(mcpPath, "/")

	healthPath := strings.TrimSpace(srv.HealthPath)
	if healthPath == "" {
		healthPath = "/healthz"
	}
	healthNorm := strings.TrimRight(healthPath, "/")

	reservedExact := []string{
		mcpNorm,
		healthNorm,
		"/favicon.ico",
		"/icon.svg",
		"/icon.png",
		"/apple-touch-icon.png",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-authorization-server",
		"/oauth/authorize",
		"/oauth/token",
	}
	if mcpNorm != "" && mcpNorm != "/" {
		reservedExact = append(reservedExact, "/.well-known/oauth-protected-resource"+mcpNorm)
	}
	for _, r := range reservedExact {
		if norm == r {
			return fmt.Errorf("subagent.review_http.path %q conflicts with reserved server endpoint %q", rawPath, r)
		}
	}

	if norm == "/preview" || strings.HasPrefix(norm, "/preview/") {
		return fmt.Errorf("subagent.review_http.path %q conflicts with reserved /preview/ route prefix", rawPath)
	}

	if srv.TasksUIEnabled {
		tasksPath := strings.TrimSpace(srv.TasksPath)
		if tasksPath == "" {
			tasksPath = "/tasks"
		}
		if !strings.HasPrefix(tasksPath, "/") {
			tasksPath = "/" + tasksPath
		}
		tasksNorm := strings.TrimRight(tasksPath, "/")
		if norm == tasksNorm || (tasksNorm != "" && strings.HasPrefix(norm, tasksNorm+"/")) {
			return fmt.Errorf("subagent.review_http.path %q conflicts with server.tasks_path %q", rawPath, tasksNorm)
		}
	}
	return nil
}
