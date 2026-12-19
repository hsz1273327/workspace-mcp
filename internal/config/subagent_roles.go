package config

import (
	"errors"
	"fmt"
	"path"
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
	//Why: Keep in strict parity with security.ValidateRelativeGlobWithOptions;
	// internal/security/rbac.go imports internal/config so internal/config cannot
	// import internal/security directly without introducing a package cycle.
	if strings.TrimSpace(raw) == "" {
		return errors.New("path pattern cannot be empty")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("path pattern contains control characters")
		}
	}
	if raw != strings.TrimSpace(raw) {
		return errors.New("path pattern must not have leading or trailing whitespace")
	}
	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") {
		return errors.New("path pattern must be relative to repository root")
	}
	if len(raw) >= 2 && ((raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')) && raw[1] == ':' {
		return errors.New("path pattern must not include drive prefix")
	}
	for _, seg := range strings.Split(strings.ReplaceAll(raw, "\\", "/"), "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("path pattern cannot contain '..' traversal")
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return errors.New("path pattern contains trailing dot or space")
		}
		if forbidDotGit && strings.EqualFold(strings.TrimRight(seg, ". "), ".git") {
			return errors.New("writable_paths cannot target .git metadata")
		}
		if seg != "**" {
			if !validSegmentGlobRanges(seg) {
				return fmt.Errorf("path pattern has malformed segment %q", seg)
			}
			if _, err := path.Match(seg, ""); err != nil {
				return fmt.Errorf("path pattern has malformed segment %q: %w", seg, err)
			}
			if forbidDotGit && seg != "*" {
				if matched, matchErr := path.Match(strings.ToLower(seg), ".git"); matchErr == nil && matched {
					return errors.New("writable_paths cannot target .git metadata")
				}
			}
		}
	}
	if forbidDotGit {
		for _, seg := range strings.FieldsFunc(raw, func(r rune) bool { return r == '/' || r == '\\' }) {
			if strings.EqualFold(strings.TrimRight(seg, ". "), ".git") {
				return errors.New("writable_paths cannot target .git metadata")
			}
		}
	}
	return nil
}

// validSegmentGlobRanges mirrors security.parseSegmentGlob character-class
// validation (including rejecting inverted lo > hi ranges such as [z-a] that
// path.Match accepts) without introducing an internal/config -> internal/security cycle.
func validSegmentGlobRanges(pattern string) bool {
	runes := []rune(pattern)
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '\\':
			if i+1 < len(runes) {
				i++
			}
		case '[':
			i++
			if i < len(runes) && runes[i] == '^' {
				i++
			}
			closed := false
			count := 0
			for i < len(runes) {
				if runes[i] == ']' && count > 0 {
					closed = true
					break
				}
				lo := runes[i]
				if lo == '\\' && i+1 < len(runes) {
					i++
					lo = runes[i]
				}
				hi := lo
				if i+2 < len(runes) && runes[i+1] == '-' && runes[i+2] != ']' {
					i += 2
					hi = runes[i]
					if hi == '\\' && i+1 < len(runes) {
						i++
						hi = runes[i]
					}
				}
				if lo > hi {
					return false
				}
				count++
				i++
			}
			if !closed {
				return false
			}
		}
	}
	return true
}
