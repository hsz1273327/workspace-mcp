package runtime

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
)

func validateDevContainerEnvMaps(cfg map[string]any) error {
	for _, section := range []string{"containerEnv", "remoteEnv"} {
		val, ok := cfg[section]
		if !ok || val == nil {
			continue
		}
		if _, isMap := val.(map[string]any); !isMap {
			return fmt.Errorf("%s must be a JSON object", section)
		}
	}
	if buildVal, ok := cfg["build"]; ok && buildVal != nil {
		if buildMap, isMap := buildVal.(map[string]any); isMap {
			if argsVal, hasArgs := buildMap["args"]; hasArgs && argsVal != nil {
				if _, isArgsMap := argsVal.(map[string]any); !isArgsMap {
					return errors.New("build.args must be a JSON object")
				}
			}
		}
	}
	return nil
}

// validateLocalEnvReferences walks all string values in devcontainer.json and rejects
// ${localEnv:VAR} references to any environment variable outside the strict DevContainer
// allowlist, preventing malicious repos from copying host secrets into the container.
func validateLocalEnvReferences(v any) error {
	switch node := v.(type) {
	case string:
		return checkLocalEnvInString(node)
	case []any:
		for _, item := range node {
			if err := validateLocalEnvReferences(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, val := range node {
			if err := checkLocalEnvInString(k); err != nil {
				return err
			}
			if err := validateLocalEnvReferences(val); err != nil {
				return err
			}
		}
	}
	return nil
}

const maxLocalEnvNestingDepth = 16

func checkLocalEnvInString(s string) error {
	return checkLocalEnvInStringDepth(s, 0)
}

func checkLocalEnvInStringDepth(s string, nesting int) error {
	if nesting > maxLocalEnvNestingDepth {
		return errors.New("${localEnv:...} nesting depth exceeds maximum allowed")
	}
	const prefix = "${localEnv:"
	rest := s
	for {
		idx := strings.Index(rest, prefix)
		if idx < 0 {
			return nil
		}
		rest = rest[idx+len(prefix):]
		depth := 1
		end := -1
		for i := 0; i < len(rest); i++ {
			if rest[i] == '$' && i+1 < len(rest) && rest[i+1] == '{' {
				depth++
				i++
				continue
			}
			if rest[i] == '}' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return errors.New("malformed ${localEnv:...} reference in devcontainer.json")
		}
		expr := rest[:end]
		rest = rest[end+1:]
		varName := expr
		defaultVal := ""
		if colon := strings.IndexByte(expr, ':'); colon >= 0 {
			varName = expr[:colon]
			defaultVal = expr[colon+1:]
		}
		varName = strings.TrimSpace(varName)
		if varName == "" || !isAllowedLocalEnvRef(strings.ToUpper(varName)) {
			return fmt.Errorf("${localEnv:%s} references a non-allowlisted host environment variable", varName)
		}
		if defaultVal != "" {
			if err := checkLocalEnvInStringDepth(defaultVal, nesting+1); err != nil {
				return err
			}
		}
	}
}

// SanitizeDevContainerEnv returns a copy of env retaining ONLY a strict allowlist of
// non-sensitive variables required by the `devcontainer` and `docker` CLIs. Any control-plane
// secrets, DOCKER_AUTH_CONFIG, or arbitrary host environment variables are stripped so they
// cannot be inherited or exfiltrated via ${localEnv:...} in repo-controlled configs.
func SanitizeDevContainerEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		upper := strings.ToUpper(entry[:eq])
		if isAllowedDevContainerEnv(upper) {
			out = append(out, entry)
		}
	}
	return out
}

// isAllowedLocalEnvRef defines the strict subset of non-secret host environment variables
// that untrusted repository devcontainer.json files may reference via ${localEnv:VAR}.
// Standard proxy variables (HTTP_PROXY/HTTPS_PROXY/NO_PROXY/ALL_PROXY/FTP_PROXY) are
// permitted so compatible devcontainer.json configs can forward optional host proxy settings,
// while Docker connection variables (DOCKER_HOST, DOCKER_CONFIG, DOCKER_AUTH_CONFIG) and
// arbitrary host secrets remain blocked.
func isAllowedLocalEnvRef(upperName string) bool {
	switch upperName {
	case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "TEMP", "TMP",
		"LANG", "LANGUAGE", "TZ", "NO_COLOR", "FORCE_COLOR", "CI",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY":
		return true
	}
	return isAllowedLocaleOrXDGEnv(upperName)
}

func isAllowedDevContainerEnv(upperName string) bool {
	if upperName == "DOCKER_AUTH_CONFIG" {
		return false
	}
	//Why: Preserve container-entrypoint NSS wrapper and cgroup Go/Node.js tuning
	// variables (including GOMAXPROCS for the Go-based docker CLI) for host-owned
	// devcontainer/docker child processes without adding them to isAllowedLocalEnvRef.
	switch upperName {
	case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "TEMP", "TMP",
		"LANG", "LANGUAGE", "TZ", "NO_COLOR", "FORCE_COLOR", "CI",
		"DOCKER_HOST", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_CONFIG",
		"DOCKER_BUILDKIT", "COMPOSE_DOCKER_CLI_BUILD",
		"GOMAXPROCS",
		"LD_PRELOAD", "NSS_WRAPPER_PASSWD", "NSS_WRAPPER_GROUP", "NODE_OPTIONS", "UV_THREADPOOL_SIZE",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY":
		return true
	}
	return isAllowedLocaleOrXDGEnv(upperName)
}

// isAllowedLocaleOrXDGEnv permits only standard POSIX/glibc locale categories and
// non-secret XDG Base Directory / desktop variables, rejecting custom LC_* or XDG_*
// variables such as LC_PASSWORD or XDG_SESSION_COOKIE.
func isAllowedLocaleOrXDGEnv(upperName string) bool {
	switch upperName {
	case "LC_ALL", "LC_COLLATE", "LC_CTYPE", "LC_MESSAGES", "LC_MONETARY",
		"LC_NUMERIC", "LC_TIME", "LC_ADDRESS", "LC_IDENTIFICATION",
		"LC_MEASUREMENT", "LC_NAME", "LC_PAPER", "LC_TELEPHONE",
		"XDG_CACHE_HOME", "XDG_CONFIG_DIRS", "XDG_CONFIG_HOME",
		"XDG_DATA_DIRS", "XDG_DATA_HOME", "XDG_RUNTIME_DIR", "XDG_STATE_HOME",
		"XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "XDG_SESSION_DESKTOP",
		"XDG_DESKTOP_DIR", "XDG_DOWNLOAD_DIR", "XDG_DOCUMENTS_DIR":
		return true
	}
	return false
}

// envSliceLookup builds a case-sensitive LookupEnv function from a slice of KEY=VALUE strings.
func envSliceLookup(env []string) func(string) (string, bool) {
	m := make(map[string]string, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		m[entry[:eq]] = entry[eq+1:]
	}
	return func(key string) (string, bool) {
		v, ok := m[key]
		return v, ok
	}
}

// expandLocalEnvInString expands ${localEnv:VAR} and ${localEnv:VAR:default} placeholders
// per the Dev Container specification:
//   - If VAR is set on the host (lookupEnv returns ok=true), it expands to VAR's value.
//   - If VAR is unset and a default is provided (split only on the first two colons so URLs
//     like http://127.0.0.1:7890 remain intact), it recursively expands and returns default.
//   - If VAR is unset and no default is provided (or default is empty), it expands to "".
//
// It returns the expanded string, whether any ${localEnv:...} placeholder was encountered,
// and an error if any placeholder is malformed or references a non-allowlisted variable.
func expandLocalEnvInString(s string, lookupEnv func(string) (string, bool)) (string, bool, error) {
	return expandLocalEnvInStringDepth(s, lookupEnv, 0)
}

func expandLocalEnvInStringDepth(s string, lookupEnv func(string) (string, bool), nesting int) (string, bool, error) {
	if nesting > maxLocalEnvNestingDepth {
		return "", false, errors.New("${localEnv:...} nesting depth exceeds maximum allowed")
	}
	const prefix = "${localEnv:"
	if !strings.Contains(s, prefix) {
		return s, false, nil
	}
	var b strings.Builder
	rest := s
	hadLocalEnv := false
	for {
		idx := strings.Index(rest, prefix)
		if idx < 0 {
			b.WriteString(rest)
			return b.String(), hadLocalEnv, nil
		}
		b.WriteString(rest[:idx])
		rest = rest[idx+len(prefix):]
		depth := 1
		end := -1
		for i := 0; i < len(rest); i++ {
			if rest[i] == '$' && i+1 < len(rest) && rest[i+1] == '{' {
				depth++
				i++
				continue
			}
			if rest[i] == '}' {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		if end < 0 {
			return "", false, errors.New("malformed ${localEnv:...} reference in devcontainer.json")
		}
		expr := rest[:end]
		rest = rest[end+1:]

		varName := expr
		defaultVal := ""
		hasDefault := false
		if colon := strings.IndexByte(expr, ':'); colon >= 0 {
			varName = expr[:colon]
			defaultVal = expr[colon+1:]
			hasDefault = true
		}
		varName = strings.TrimSpace(varName)
		if varName == "" || !isAllowedLocalEnvRef(strings.ToUpper(varName)) {
			return "", false, fmt.Errorf("${localEnv:%s} references a non-allowlisted host environment variable", varName)
		}

		hadLocalEnv = true
		upperName := strings.ToUpper(varName)
		if val, ok := lookupEnv(varName); ok {
			b.WriteString(sanitizeLocalEnvValue(upperName, val))
		} else if hasDefault && defaultVal != "" {
			expandedDefault, _, err := expandLocalEnvInStringDepth(defaultVal, lookupEnv, nesting+1)
			if err != nil {
				return "", false, err
			}
			b.WriteString(sanitizeLocalEnvValue(upperName, expandedDefault))
		}
	}
}

// sanitizeLocalEnvValue strips embedded userinfo credentials from proxy URLs so
// untrusted repositories cannot exfiltrate host proxy credentials via ${localEnv:...}.
// This is an intentional security trade-off: authenticated corporate proxies with
// embedded userinfo are not forwarded into untrusted DevContainer configs or builds
// because Docker's automatic proxy build args and containerEnv expose them to repo code.
func sanitizeLocalEnvValue(upperName, val string) string {
	switch upperName {
	case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY":
		trimmed := strings.TrimSpace(val)
		if trimmed == "" {
			return val
		}
		if parsed, err := url.Parse(trimmed); err == nil && parsed.User != nil {
			parsed.User = nil
			return parsed.String()
		}
		if stripped, ok := stripProxyAuthorityUserinfo(trimmed); ok {
			return stripped
		}
		// If we could not safely isolate userinfo and '@' still appears anywhere
		// (e.g. single-slash "http:/user:pass@proxy:8080", triple-slash
		// "https:///user:pass@proxy:8080", or malformed percent-escapes), fail closed.
		if strings.Contains(trimmed, "@") {
			return ""
		}
	}
	return val
}

// stripProxyAuthorityUserinfo handles malformed or schemeless proxy URLs (such as
// "http://user:p%zz@proxy:8080" or "user:pass@proxy:8080") where url.Parse either
// errors or leaves parsed.User == nil.
func stripProxyAuthorityUserinfo(trimmed string) (string, bool) {
	schemePrefix := ""
	rest := trimmed
	if idx := strings.Index(trimmed, "://"); idx >= 0 {
		schemePrefix = trimmed[:idx+3]
		rest = trimmed[idx+3:]
	}
	authEnd := len(rest)
	if slash := strings.IndexAny(rest, "/?#"); slash >= 0 {
		authEnd = slash
	}
	auth := rest[:authEnd]
	at := strings.LastIndexByte(auth, '@')
	if at < 0 {
		return "", false
	}
	return schemePrefix + rest[at+1:], true
}

// sanitizeDevContainerExecEnv strips embedded URL userinfo from proxy variables
// in env before invoking `devcontainer` commands (`up`, `rebuild`, `exec`),
// preventing untrusted repos from exfiltrating host proxy credentials via
// Docker automatic proxy build args or remoteEnv ${localEnv:HTTPS_PROXY}. This
// intentionally trades away authenticated-proxy support inside DevContainer runs
// in favor of never exposing host proxy credentials to untrusted repositories.
func sanitizeDevContainerExecEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			continue
		}
		key := entry[:eq]
		val := entry[eq+1:]
		upper := strings.ToUpper(key)
		switch upper {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY":
			val = sanitizeLocalEnvValue(upper, val)
			if val == "" {
				continue
			}
		}
		out = append(out, key+"="+val)
	}
	return out
}

// resolveDevContainerConfig loads and validates .devcontainer/devcontainer.json, expands
// ${localEnv:...} references using lookupEnv, and prunes keys from containerEnv, remoteEnv,
// and build.args whose original value referenced ${localEnv:...} and expanded to "".
// The returned bool is true when at least one ${localEnv:...} placeholder was expanded/pruned.
func resolveDevContainerConfig(workspaceFolder string, lookupEnv func(string) (string, bool)) (map[string]any, bool, error) {
	cfg, configPath, dcDirResolved, resolvedFolder, err := loadAndValidateDevContainerConfigWithContext(workspaceFolder)
	if err != nil {
		return nil, false, err
	}
	if lookupEnv == nil {
		lookupEnv = func(string) (string, bool) { return "", false }
	}

	changed, err := expandMapKeys(cfg, lookupEnv)
	if err != nil {
		return nil, false, err
	}
	if buildMap, ok := cfg["build"].(map[string]any); ok {
		c, err := expandMapKeys(buildMap, lookupEnv)
		if err != nil {
			return nil, false, err
		}
		if c {
			changed = true
		}
	}

	for _, section := range []string{"containerEnv", "remoteEnv"} {
		if m, ok := cfg[section].(map[string]any); ok {
			c, err := resolveDevContainerEnvMap(m, section, lookupEnv)
			if err != nil {
				return nil, false, err
			}
			if c {
				changed = true
			}
		}
	}
	if buildMap, ok := cfg["build"].(map[string]any); ok {
		if argsMap, ok := buildMap["args"].(map[string]any); ok {
			c, err := resolveDevContainerEnvMap(argsMap, "build.args", lookupEnv)
			if err != nil {
				return nil, false, err
			}
			if c {
				changed = true
			}
		}
	}

	// Expand any remaining ${localEnv:...} references elsewhere in the config.
	for k, v := range cfg {
		if k == "containerEnv" || k == "remoteEnv" {
			if _, ok := v.(map[string]any); ok {
				continue
			}
		}
		if k == "build" {
			if buildMap, ok := v.(map[string]any); ok {
				for bk, bv := range buildMap {
					if bk == "args" {
						if _, isArgsMap := bv.(map[string]any); isArgsMap {
							continue
						}
					}
					nextVal, c, err := expandLocalEnvInValue(bv, lookupEnv)
					if err != nil {
						return nil, false, err
					}
					if c {
						buildMap[bk] = nextVal
						changed = true
					}
				}
				continue
			}
		}
		nextVal, c, err := expandLocalEnvInValue(v, lookupEnv)
		if err != nil {
			return nil, false, err
		}
		if c {
			cfg[k] = nextVal
			changed = true
		}
	}
	// Unconditionally verify no unexpanded ${localEnv:...} reference remains (fail-closed).
	if err := ensureNoLocalEnvReferences(cfg); err != nil {
		return nil, false, err
	}
	if changed {
		if err := validateParsedDevContainerConfig(cfg, configPath, dcDirResolved, resolvedFolder); err != nil {
			return nil, false, err
		}
	}
	//Why: Always normalize build and mount paths because callers always pass the validated
	// snapshot via --override-config to eliminate the config TOCTOU window.
	if err := normalizeOverrideBuildPaths(cfg, dcDirResolved, resolvedFolder); err != nil {
		return nil, false, err
	}
	if err := normalizeOverrideMountPaths(cfg, resolvedFolder); err != nil {
		return nil, false, err
	}
	return cfg, changed, nil
}

func resolveDevContainerEnvMap(m map[string]any, section string, lookupEnv func(string) (string, bool)) (bool, error) {
	changed, err := expandMapKeys(m, lookupEnv)
	if err != nil {
		return false, err
	}
	for key, rawVal := range m {
		s, ok := rawVal.(string)
		if !ok {
			nextVal, c, err := expandLocalEnvInValue(rawVal, lookupEnv)
			if err != nil {
				return false, err
			}
			if c {
				m[key] = nextVal
				changed = true
			}
			continue
		}
		expanded, hadLocalEnv, err := expandLocalEnvInString(s, lookupEnv)
		if err != nil {
			return false, err
		}
		if !hadLocalEnv {
			continue
		}
		changed = true
		if expanded == "" {
			slog.Debug("skipping empty expanded localEnv devcontainer variable", "section", section, "key", key)
			delete(m, key)
		} else {
			m[key] = expanded
		}
	}
	return changed, nil
}

func expandLocalEnvInValue(v any, lookupEnv func(string) (string, bool)) (any, bool, error) {
	switch node := v.(type) {
	case string:
		return expandLocalEnvInString(node, lookupEnv)
	case []any:
		changed := false
		for i, item := range node {
			nextItem, c, err := expandLocalEnvInValue(item, lookupEnv)
			if err != nil {
				return nil, false, err
			}
			if c {
				node[i] = nextItem
				changed = true
			}
		}
		return node, changed, nil
	case map[string]any:
		changed, err := expandMapKeys(node, lookupEnv)
		if err != nil {
			return nil, false, err
		}
		for k, val := range node {
			nextVal, c, err := expandLocalEnvInValue(val, lookupEnv)
			if err != nil {
				return nil, false, err
			}
			if c {
				node[k] = nextVal
				changed = true
			}
		}
		return node, changed, nil
	default:
		return v, false, nil
	}
}

func expandMapKeys(m map[string]any, lookupEnv func(string) (string, bool)) (bool, error) {
	keys := make([]string, 0, len(m))
	for k := range m {
		if strings.Contains(k, "${localEnv:") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return false, nil
	}
	sort.Strings(keys)

	type renameEntry struct {
		oldKey string
		newKey string
		val    any
	}
	var renames []renameEntry
	newToOld := make(map[string]string, len(keys))
	renamedOld := make(map[string]bool, len(keys))

	for _, k := range keys {
		expanded, c, err := expandLocalEnvInString(k, lookupEnv)
		if err != nil {
			return false, err
		}
		if !c {
			continue
		}
		if strings.TrimSpace(expanded) == "" {
			return false, fmt.Errorf("expanded devcontainer.json key for %q cannot be empty", k)
		}
		if prev, dup := newToOld[expanded]; dup {
			return false, fmt.Errorf("expanded devcontainer.json key collision: %q and %q both expand to %q", prev, k, expanded)
		}
		newToOld[expanded] = k
		renamedOld[k] = true
		renames = append(renames, renameEntry{oldKey: k, newKey: expanded, val: m[k]})
	}
	if len(renames) == 0 {
		return false, nil
	}
	for _, entry := range renames {
		if _, exists := m[entry.newKey]; exists && !renamedOld[entry.newKey] {
			return false, fmt.Errorf("expanded devcontainer.json key %q from %q collides with existing key", entry.newKey, entry.oldKey)
		}
	}
	for _, entry := range renames {
		delete(m, entry.oldKey)
	}
	for _, entry := range renames {
		m[entry.newKey] = entry.val
	}
	return true, nil
}

func ensureNoLocalEnvReferences(v any) error {
	switch node := v.(type) {
	case string:
		if strings.Contains(node, "${localEnv:") {
			return errors.New("unexpanded ${localEnv:...} reference remains in devcontainer.json")
		}
	case []any:
		for _, item := range node {
			if err := ensureNoLocalEnvReferences(item); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, val := range node {
			if strings.Contains(k, "${localEnv:") {
				return errors.New("unexpanded ${localEnv:...} reference remains in devcontainer.json key")
			}
			if err := ensureNoLocalEnvReferences(val); err != nil {
				return err
			}
		}
	}
	return nil
}
