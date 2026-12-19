package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

func validateSubagentRoleConfig(name string, role SubagentRoleConfig, maxTimeout time.Duration) error {
	trimmed := strings.TrimSpace(name)
	//Why: Reject leading/trailing whitespace in role map keys so configured roles cannot pass
	// validation while remaining unreachable via trimmed runtime lookups.
	if trimmed == "" || trimmed != name || strings.ContainsAny(trimmed, " \t\r\n/\\:\x00") {
		return fmt.Errorf("invalid subagent.roles name %q", name)
	}
	em := strings.ToLower(strings.TrimSpace(role.ExecMode))
	switch em {
	case "", "subagent", "direct", "devcontainer":
	default:
		return fmt.Errorf("subagent.roles[%q].exec_mode %q is invalid (must be subagent, direct, or devcontainer)", name, role.ExecMode)
	}
	if role.Timeout.Duration < 0 {
		return fmt.Errorf("subagent.roles[%q].timeout cannot be negative", name)
	}
	if maxTimeout > 0 && role.Timeout.Duration > maxTimeout {
		return fmt.Errorf("subagent.roles[%q].timeout (%s) cannot exceed subagent.max_timeout (%s)", name, role.Timeout.Duration, maxTimeout)
	}
	for _, arg := range role.ExtraArgs {
		if strings.ContainsAny(arg, "\r\n\x00") {
			return fmt.Errorf("subagent.roles[%q].extra_args contains control characters", name)
		}
	}
	for _, p := range role.WritablePaths {
		if err := validateRolePathGlob(p, true); err != nil {
			return fmt.Errorf("subagent.roles[%q].writable_paths entry %q: %w", name, p, err)
		}
	}
	for _, p := range role.DeniedPaths {
		if err := validateRolePathGlob(p, false); err != nil {
			return fmt.Errorf("subagent.roles[%q].denied_paths entry %q: %w", name, p, err)
		}
	}
	return nil
}

func validateRolePathGlob(raw string, forbidDotGit bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("path pattern cannot be empty")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return errors.New("path pattern contains control characters")
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return errors.New("path pattern must be relative to repository root")
	}
	for _, seg := range strings.Split(strings.ReplaceAll(s, "\\", "/"), "/") {
		if seg == ".." {
			return errors.New("path pattern cannot contain '..' traversal")
		}
		if forbidDotGit && strings.EqualFold(seg, ".git") {
			return errors.New("writable_paths cannot target .git metadata")
		}
	}
	return nil
}
