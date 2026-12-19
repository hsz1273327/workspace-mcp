package runtime

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxDevContainerConfigBytes = 1 << 20 // 1 MiB

// ValidateDevContainerConfig validates a repository's .devcontainer/devcontainer.json
// (including side-effect-free ${localEnv:...} expansion and post-expansion security
// revalidation) before it is handed to `@devcontainers/cli` or accepted on idempotent
// running fast paths.
//
// The devcontainer CLI runs on the control-plane host outside the Landlock
// sandbox, so a malicious repository config could otherwise escape the sandbox
// through host-side lifecycle hooks, privileged containers, or host bind mounts.
func ValidateDevContainerConfig(workspaceFolder string) error {
	return ValidateDevContainerConfigWithLookup(workspaceFolder, envSliceLookup(SanitizeDevContainerEnv(os.Environ())))
}

// ValidateDevContainerConfigWithLookup validates .devcontainer/devcontainer.json using
// lookupEnv for side-effect-free ${localEnv:...} expansion and post-expansion security
// revalidation. Callers with an executor/router envFilter should pass the same sanitized
// lookup environment used by devcontainer up/rebuild.
func ValidateDevContainerConfigWithLookup(workspaceFolder string, lookupEnv func(string) (string, bool)) error {
	_, _, err := resolveDevContainerConfig(workspaceFolder, lookupEnv)
	return err
}

func loadAndValidateDevContainerConfigWithContext(workspaceFolder string) (map[string]any, string, string, string, error) {
	folder := strings.TrimSpace(workspaceFolder)
	if folder == "" {
		return nil, "", "", "", errors.New("workspace folder cannot be empty")
	}
	absFolder, err := filepath.Abs(folder)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("resolve devcontainer workspace folder %q: %w", folder, err)
	}
	resolvedFolder, err := filepath.EvalSymlinks(absFolder)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("resolve devcontainer workspace folder %q: %w", folder, err)
	}

	dcDir := filepath.Join(absFolder, ".devcontainer")
	dcDirResolved, err := filepath.EvalSymlinks(dcDir)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("devcontainer config directory %q is missing or unresolvable: %w", dcDir, err)
	}
	if err := ensureStrictlyInside(resolvedFolder, dcDirResolved); err != nil {
		return nil, "", "", "", fmt.Errorf("devcontainer config directory %q escapes the workspace: %w", dcDir, err)
	}
	dcDirInfo, err := os.Stat(dcDirResolved)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("stat devcontainer config directory %q: %w", dcDir, err)
	}
	if !dcDirInfo.IsDir() {
		return nil, "", "", "", fmt.Errorf("devcontainer config path %q is not a directory", dcDir)
	}

	configPath := filepath.Join(dcDir, "devcontainer.json")
	configResolved, err := filepath.EvalSymlinks(configPath)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("devcontainer config %q is missing or unresolvable: %w", configPath, err)
	}
	if err := ensureStrictlyInside(resolvedFolder, configResolved); err != nil {
		return nil, "", "", "", fmt.Errorf("devcontainer config %q escapes the workspace: %w", configPath, err)
	}
	configInfo, err := os.Stat(configResolved)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("stat devcontainer config %q: %w", configPath, err)
	}
	if !configInfo.Mode().IsRegular() {
		return nil, "", "", "", fmt.Errorf("devcontainer config %q is not a regular file", configPath)
	}
	if configInfo.Size() > maxDevContainerConfigBytes {
		return nil, "", "", "", fmt.Errorf("devcontainer config %q exceeds maximum allowed size of %d bytes", configPath, maxDevContainerConfigBytes)
	}

	raw, err := os.ReadFile(configResolved)
	if err != nil {
		return nil, "", "", "", fmt.Errorf("read devcontainer config %q: %w", configPath, err)
	}
	if len(raw) > maxDevContainerConfigBytes {
		return nil, "", "", "", fmt.Errorf("devcontainer config %q exceeds maximum allowed size of %d bytes", configPath, maxDevContainerConfigBytes)
	}

	cleaned := stripJSONC(raw)
	var cfg map[string]any
	if err := json.Unmarshal(cleaned, &cfg); err != nil {
		return nil, "", "", "", fmt.Errorf("invalid devcontainer config %q: %w", configPath, err)
	}
	if cfg == nil {
		return nil, "", "", "", fmt.Errorf("invalid devcontainer config %q: expected a JSON object", configPath)
	}

	if err := validateParsedDevContainerConfig(cfg, configPath, dcDirResolved, resolvedFolder); err != nil {
		return nil, "", "", "", err
	}
	return cfg, configPath, dcDirResolved, resolvedFolder, nil
}

func validateParsedDevContainerConfig(cfg map[string]any, configPath, dcDirResolved, resolvedFolder string) error {
	if err := validateInitializeCommand(cfg); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateDockerComposeFile(cfg); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateTopLevelSecurityFields(cfg); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateRunArgs(cfg["runArgs"], resolvedFolder); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateMounts(cfg["mounts"], resolvedFolder); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateWorkspaceMount(cfg["workspaceMount"], resolvedFolder); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateFeatures(cfg); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateBuildPaths(cfg, dcDirResolved, resolvedFolder); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateDevContainerEnvMaps(cfg); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	if err := validateLocalEnvReferences(cfg); err != nil {
		return fmt.Errorf("unsafe devcontainer config %q: %w", configPath, err)
	}
	return nil
}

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

func ensureStrictlyInside(root, target string) error {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	if rel == "." || rel == "" || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path %q is outside workspace root %q", target, root)
	}
	return nil
}

func validateInitializeCommand(cfg map[string]any) error {
	value, ok := cfg["initializeCommand"]
	if !ok || value == nil {
		return nil
	}
	switch v := value.(type) {
	case string:
		if strings.TrimSpace(v) == "" {
			return nil
		}
	case []any:
		if len(v) == 0 {
			return nil
		}
	case map[string]any:
		if len(v) == 0 {
			return nil
		}
	}
	return errors.New(`initializeCommand is forbidden because @devcontainers/cli executes it on the control-plane host outside the Landlock sandbox`)
}

// validateDockerComposeFile rejects configs that delegate container definitions to a
// Docker Compose file. Compose files are loaded by @devcontainers/cli on the control-plane
// host and can declare privileged containers, host bind mounts, and host-side overrides
// that never pass through devcontainer.json validation.
func validateDockerComposeFile(cfg map[string]any) error {
	value, ok := cfg["dockerComposeFile"]
	if !ok || value == nil {
		return nil
	}
	present := true
	switch v := value.(type) {
	case string:
		present = strings.TrimSpace(v) != ""
	case []any:
		present = len(v) > 0
	case []string:
		present = len(v) > 0
	}
	if !present {
		return nil
	}
	return errors.New("dockerComposeFile is forbidden because Docker Compose files can specify privileged containers, host bind mounts, and host-side overrides outside devcontainer.json validation")
}

// validateTopLevelSecurityFields rejects Dev Container spec top-level container
// privilege/capability/securityOpt properties that @devcontainers/cli translates
// directly into docker run flags outside runArgs.
func validateTopLevelSecurityFields(cfg map[string]any) error {
	if rawPriv, ok := cfg["privileged"]; ok && rawPriv != nil {
		if b, isBool := rawPriv.(bool); !isBool || b {
			return errors.New("top-level privileged is forbidden (privileged container)")
		}
	}
	if rawCapAdd, ok := cfg["capAdd"]; ok && rawCapAdd != nil {
		list, ok := rawCapAdd.([]any)
		if !ok || len(list) > 0 {
			return errors.New("top-level capAdd is forbidden (adding Linux capabilities is denied by default)")
		}
	}
	if rawSecOpt, ok := cfg["securityOpt"]; ok && rawSecOpt != nil {
		list, ok := rawSecOpt.([]any)
		if !ok {
			return errors.New("top-level securityOpt must be an array of strings")
		}
		for i, item := range list {
			s, ok := item.(string)
			if !ok {
				return fmt.Errorf("top-level securityOpt[%d] must be a string", i)
			}
			if isDangerousSecurityOpt(s) {
				return fmt.Errorf("top-level securityOpt %q is forbidden (disables container isolation)", s)
			}
		}
	}
	return nil
}

func validateRunArgs(raw any, workspaceFolder string) error {
	if raw == nil {
		return nil
	}
	list, ok := raw.([]any)
	if !ok {
		return errors.New("runArgs must be an array of strings")
	}
	args := make([]string, 0, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok {
			return fmt.Errorf("runArgs[%d] must be a string", i)
		}
		args = append(args, s)
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		lower := strings.ToLower(strings.TrimSpace(arg))
		if lower == "" {
			continue
		}

		name, value, hasValue, err := splitDockerFlag(arg)
		if err != nil {
			return err
		}
		if name == "" {
			continue
		}

		switch name {
		case "--privileged":
			return fmt.Errorf("runArgs %q is forbidden (privileged container)", arg)
		case "--pid", "--net", "--network", "--ipc", "--uts", "--userns", "--cgroupns":
			if !hasValue {
				if i+1 < len(args) {
					value = args[i+1]
					i++
				}
			}
			valLower := strings.ToLower(strings.TrimSpace(value))
			if valLower == "host" {
				return fmt.Errorf("runArgs %q is forbidden (host namespace sharing)", arg)
			}
			if strings.HasPrefix(valLower, "container:") {
				return fmt.Errorf("runArgs %q is forbidden (cross-container namespace sharing)", arg)
			}
		case "--device", "--device-cgroup-rule", "--gpus":
			return fmt.Errorf("runArgs %q is forbidden (host device or GPU passthrough)", arg)
		case "--env-file", "--cidfile", "--label-file":
			return fmt.Errorf("runArgs %q is forbidden (host file path access outside workspace mount validation)", arg)
		//Why: DevContainerExecutor identifies, stops, and cleans up containers strictly via Docker labels (devcontainer.local_folder); allowing repo-controlled --label/-l lets an untrusted repo spoof another workspace's container identity.
		case "-l", "--label":
			return fmt.Errorf("runArgs %q is forbidden (Docker container label injection can collide with DevContainer identity labels)", arg)
		case "--volumes-from":
			return fmt.Errorf("runArgs %q is forbidden (mounts volumes from another container)", arg)
		case "--security-opt":
			if !hasValue && i+1 < len(args) {
				value = args[i+1]
				i++
			}
			if isDangerousSecurityOpt(value) {
				return fmt.Errorf("runArgs %q is forbidden (disables container isolation)", arg)
			}
		case "--cap-add":
			if !hasValue && i+1 < len(args) {
				value = args[i+1]
				i++
			}
			if !isAllowedCapability(value) {
				return fmt.Errorf("runArgs %q is forbidden (dangerous Linux capability: adding capabilities is denied by default)", arg)
			}
		case "-v", "--volume":
			if !hasValue && i+1 < len(args) {
				value = args[i+1]
				i++
			}
			if err := validateVolumeArgument(value, workspaceFolder); err != nil {
				return err
			}
		case "--mount":
			if !hasValue && i+1 < len(args) {
				value = args[i+1]
				i++
			}
			if err := validateMountSpec(value, workspaceFolder); err != nil {
				return err
			}
		case "-e", "-u", "-w", "-h", "-m", "-c", "-p", "-a":
			if !hasValue && i+1 < len(args) {
				i++
			}
		}
	}
	return nil
}

// splitDockerFlag parses a Docker runArgs flag token, including spf13/pflag short-option
// clusters (e.g. "-dv", "-iv=/etc:/mnt", "-deFOO=bar"). Unknown or unparseable short
// clusters fail closed so they cannot smuggle -v or other host-escape flags past validation.
func splitDockerFlag(arg string) (name, value string, hasValue bool, err error) {
	trimmed := strings.TrimSpace(arg)
	if !strings.HasPrefix(trimmed, "-") || trimmed == "-" || trimmed == "--" {
		return "", "", false, nil
	}
	if strings.HasPrefix(trimmed, "--") {
		if idx := strings.IndexByte(trimmed, '='); idx >= 0 {
			return strings.ToLower(trimmed[:idx]), trimmed[idx+1:], true, nil
		}
		return strings.ToLower(trimmed), "", false, nil
	}

	// Parse short-option cluster according to Docker/pflag rules:
	// boolean flags (-d, -i, -t, -P) may precede another short flag in the same token,
	// while value-taking short flags consume the remainder of the token (optional leading '=')
	// or the following argument.
	for j := 1; j < len(trimmed); j++ {
		ch := trimmed[j]
		switch ch {
		case 'd', 'i', 't', 'P':
			continue
		case 'v':
			rest := trimmed[j+1:]
			if rest == "" {
				return "-v", "", false, nil
			}
			if strings.HasPrefix(rest, "=") {
				return "-v", rest[1:], true, nil
			}
			return "-v", rest, true, nil
		case 'e', 'l', 'u', 'w', 'h', 'm', 'c', 'p', 'a':
			rest := trimmed[j+1:]
			if rest == "" {
				return "-" + string(ch), "", false, nil
			}
			if strings.HasPrefix(rest, "=") {
				return "-" + string(ch), rest[1:], true, nil
			}
			return "-" + string(ch), rest, true, nil
		default:
			return "", "", false, fmt.Errorf("runArgs %q contains unsupported or ambiguous short Docker flag '-%c'", arg, ch)
		}
	}
	return "", "", false, nil
}

func isDangerousSecurityOpt(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	if lower == "" {
		return false
	}
	return strings.Contains(lower, "unconfined") ||
		strings.Contains(lower, "label=disable") ||
		strings.Contains(lower, "label:disable")
}

// isAllowedCapability enforces a default-deny policy on --cap-add in repo-controlled
// devcontainer.json so dangerous capabilities (SYS_ADMIN, MKNOD, SYS_RAWIO, BPF, PERFMON,
// etc.) cannot be granted by untrusted repositories.
func isAllowedCapability(value string) bool {
	return strings.TrimSpace(value) == ""
}

func validateVolumeArgument(value, workspaceFolder string) error {
	spec := strings.TrimSpace(value)
	if spec == "" {
		return nil
	}
	if strings.Contains(strings.ToLower(spec), "docker.sock") {
		return fmt.Errorf("runArgs volume %q is forbidden (Docker socket access)", value)
	}
	source := volumeSource(spec)
	if source == "" || !isHostPathLike(source) {
		return nil
	}
	return ensureMountSourceInsideWorkspace(source, workspaceFolder, "runArgs volume")
}

func validateMountSpec(value, workspaceFolder string) error {
	spec := strings.TrimSpace(value)
	if spec == "" {
		return nil
	}
	lower := strings.ToLower(spec)
	if strings.Contains(lower, "docker.sock") {
		return fmt.Errorf("runArgs mount %q is forbidden (Docker socket access)", value)
	}
	if strings.Contains(spec, "=") {
		fields, _, err := parseCommaFields(spec)
		if err != nil {
			return fmt.Errorf("runArgs mount %q is invalid: %w", value, err)
		}
		if hasRecognizedMountKey(fields) {
			return validateMountFields(fields, workspaceFolder, "runArgs mount")
		}
	}
	source := volumeSource(spec)
	if source == "" || !isHostPathLike(source) {
		return nil
	}
	return ensureMountSourceInsideWorkspace(source, workspaceFolder, "runArgs mount")
}

func validateMounts(raw any, workspaceFolder string) error {
	if raw == nil {
		return nil
	}
	list, ok := raw.([]any)
	if !ok {
		return errors.New("mounts must be an array of strings or objects")
	}
	for i, item := range list {
		switch v := item.(type) {
		case string:
			if err := validateMountString(v, workspaceFolder); err != nil {
				return fmt.Errorf("mounts[%d]: %w", i, err)
			}
		case map[string]any:
			fields := make(map[string]string, len(v))
			for key, rawVal := range v {
				normKey := strings.ToLower(strings.TrimSpace(key))
				var val string
				switch rv := rawVal.(type) {
				case string:
					val = strings.TrimSpace(rv)
				case bool:
					switch normKey {
					case "readonly", "ro", "bind-nonrecursive", "volume-nocopy":
						if rv {
							val = "true"
						} else {
							val = "false"
						}
					default:
						return fmt.Errorf("mounts[%d]: field %q must be a string", i, normKey)
					}
				default:
					return fmt.Errorf("mounts[%d]: field %q must be a string", i, normKey)
				}
				prev, exists := fields[normKey]
				if exists && prev != "" && val != "" && prev != val {
					return fmt.Errorf("mounts[%d]: conflicting duplicate %q keys (%q vs %q)", i, normKey, prev, val)
				}
				if !exists || prev == "" {
					fields[normKey] = val
				}
			}
			if err := validateMountFields(fields, workspaceFolder, "mounts entry"); err != nil {
				return fmt.Errorf("mounts[%d]: %w", i, err)
			}
		default:
			return fmt.Errorf("mounts[%d] must be a string or object", i)
		}
	}
	return nil
}

func validateWorkspaceMount(raw any, workspaceFolder string) error {
	if raw == nil {
		return nil
	}
	spec, ok := raw.(string)
	if !ok {
		return errors.New("workspaceMount must be a string")
	}
	if err := validateMountString(spec, workspaceFolder); err != nil {
		return fmt.Errorf("workspaceMount: %w", err)
	}
	return nil
}

func validateBuildPaths(cfg map[string]any, dcDirResolved, workspaceFolder string) error {
	checkRelPath := func(raw any, field string) error {
		if raw == nil {
			return nil
		}
		s, ok := raw.(string)
		if !ok {
			return fmt.Errorf("%s must be a string", field)
		}
		s = strings.TrimSpace(s)
		if s == "" {
			return nil
		}
		if strings.Contains(s, "$") {
			return fmt.Errorf("%s %q must not use dynamic environment-variable paths", field, s)
		}
		var candidate string
		if filepath.IsAbs(s) {
			candidate = filepath.Clean(s)
		} else {
			candidate = filepath.Clean(filepath.Join(dcDirResolved, filepath.FromSlash(s)))
		}
		resolved := evalSymlinksBestEffort(candidate)
		rel, err := filepath.Rel(workspaceFolder, resolved)
		if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s %q resolves outside workspace root %q", field, s, workspaceFolder)
		}
		return nil
	}

	hasNonEmptyString := func(raw any) bool {
		s, ok := raw.(string)
		return ok && strings.TrimSpace(s) != ""
	}

	if err := checkRelPath(cfg["dockerFile"], "dockerFile"); err != nil {
		return err
	}
	if err := checkRelPath(cfg["context"], "context"); err != nil {
		return err
	}
	hasTopDockerFile := hasNonEmptyString(cfg["dockerFile"])
	hasTopContext := hasNonEmptyString(cfg["context"])
	if hasTopContext && !hasTopDockerFile {
		if err := checkRelPath("Dockerfile", "default Dockerfile"); err != nil {
			return err
		}
	}
	if rawBuild, ok := cfg["build"]; ok && rawBuild != nil {
		buildMap, ok := rawBuild.(map[string]any)
		if !ok {
			return errors.New("build must be an object")
		}
		if err := checkRelPath(buildMap["dockerfile"], "build.dockerfile"); err != nil {
			return err
		}
		if err := checkRelPath(buildMap["dockerFile"], "build.dockerFile"); err != nil {
			return err
		}
		if err := checkRelPath(buildMap["context"], "build.context"); err != nil {
			return err
		}
		hasBuildDockerFile := hasNonEmptyString(buildMap["dockerfile"]) || hasNonEmptyString(buildMap["dockerFile"])
		if !hasBuildDockerFile && !hasTopDockerFile {
			if err := checkRelPath("Dockerfile", "build.dockerfile (default)"); err != nil {
				return err
			}
		}
		if rawOpts, hasOpts := buildMap["options"]; hasOpts && rawOpts != nil {
			switch v := rawOpts.(type) {
			case []any:
				if len(v) > 0 {
					return errors.New("build.options is forbidden because arbitrary docker build flags (such as --network=host or --output) can bypass isolation or write outside the workspace")
				}
			default:
				return errors.New("build.options is forbidden because arbitrary docker build flags can bypass isolation")
			}
		}
	}
	return nil
}

// validateFeatures rejects non-empty Dev Container features declarations because feature
// metadata (devcontainer-feature.json) can inject privileged containers, capAdd,
// securityOpt, or host mounts outside devcontainer.json static validation.
func validateFeatures(cfg map[string]any) error {
	value, ok := cfg["features"]
	if !ok || value == nil {
		return nil
	}
	if m, ok := value.(map[string]any); ok && len(m) == 0 {
		return nil
	}
	return errors.New("features is forbidden because Dev Container features can declare privileged containers, extra capabilities, securityOpt, or host bind mounts outside devcontainer.json validation")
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

func validateMountString(spec, workspaceFolder string) error {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil
	}
	if strings.Contains(strings.ToLower(trimmed), "docker.sock") {
		return fmt.Errorf("mount %q is forbidden (Docker socket access)", spec)
	}
	if strings.Contains(trimmed, "=") {
		fields, _, err := parseCommaFields(trimmed)
		if err != nil {
			return fmt.Errorf("mount %q is invalid: %w", spec, err)
		}
		if hasRecognizedMountKey(fields) {
			return validateMountFields(fields, workspaceFolder, "mount")
		}
	}
	source := volumeSource(trimmed)
	if source == "" || !isHostPathLike(source) {
		return nil
	}
	return ensureMountSourceInsideWorkspace(source, workspaceFolder, "mount")
}

var recognizedMountKeys = map[string]struct{}{
	"type":              {},
	"source":            {},
	"src":               {},
	"target":            {},
	"dst":               {},
	"destination":       {},
	"readonly":          {},
	"ro":                {},
	"consistency":       {},
	"bind-propagation":  {},
	"bind-nonrecursive": {},
	"volume-nocopy":     {},
	"volume-driver":     {},
	"volume-opt":        {},
	"tmpfs-size":        {},
	"tmpfs-mode":        {},
}

func hasRecognizedMountKey(fields map[string]string) bool {
	for k := range fields {
		if _, ok := recognizedMountKeys[k]; ok {
			return true
		}
	}
	return false
}

func validateMountFields(fields map[string]string, workspaceFolder, label string) error {
	mountType := strings.ToLower(strings.TrimSpace(fields["type"]))
	if _, hasDriver := fields["volume-driver"]; hasDriver {
		return fmt.Errorf("%s specifies forbidden volume-driver option", label)
	}
	if _, hasOpt := fields["volume-opt"]; hasOpt {
		return fmt.Errorf("%s specifies forbidden volume-opt option", label)
	}
	sourceVal := strings.TrimSpace(fields["source"])
	srcVal := strings.TrimSpace(fields["src"])
	if sourceVal != "" && srcVal != "" && sourceVal != srcVal {
		return fmt.Errorf("%s specifies conflicting source (%q) and src (%q) values", label, sourceVal, srcVal)
	}
	source := sourceVal
	if source == "" {
		source = srcVal
	}
	if source == "" {
		return nil
	}
	if strings.Contains(strings.ToLower(source), "docker.sock") {
		return fmt.Errorf("%s %q is forbidden (Docker socket access)", label, source)
	}
	//Why: Plain Docker named volumes (with volume-driver/volume-opt already blocked above)
	// are intentionally permitted for standard DevContainer build caches (e.g. go-mod-cache)
	// under workspace-mcp's dedicated DinD daemon rather than host bind mounts.
	if mountType == "volume" && !isHostPathLike(source) {
		return nil
	}
	if mountType == "bind" || isHostPathLike(source) {
		return ensureMountSourceInsideWorkspace(source, workspaceFolder, label)
	}
	return nil
}

func parseCommaFields(spec string) (map[string]string, []string, error) {
	if strings.ContainsAny(spec, "\r\n") {
		return nil, nil, errors.New("mount specification must not contain newlines")
	}
	r := csv.NewReader(strings.NewReader(spec))
	parts, err := r.Read()
	if err != nil {
		return nil, nil, fmt.Errorf("malformed CSV mount fields: %w", err)
	}
	if _, extraErr := r.Read(); extraErr != io.EOF {
		return nil, nil, errors.New("mount specification must be a single CSV record")
	}
	fields := make(map[string]string)
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		idx := strings.IndexByte(part, '=')
		if idx < 0 {
			fields[strings.ToLower(part)] = ""
			continue
		}
		key := strings.ToLower(strings.TrimSpace(part[:idx]))
		val := strings.TrimSpace(part[idx+1:])
		prev, exists := fields[key]
		if exists && prev != "" && val != "" && prev != val {
			return nil, nil, fmt.Errorf("conflicting duplicate %q mount fields (%q vs %q)", key, prev, val)
		}
		if !exists || prev == "" {
			fields[key] = val
		}
	}
	return fields, parts, nil
}

func volumeSource(spec string) string {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, ":")
	if len(parts) < 2 {
		return ""
	}
	return strings.TrimSpace(parts[0])
}

func isHostPathLike(source string) bool {
	s := strings.TrimSpace(source)
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~") {
		return true
	}
	if strings.Contains(s, "$") || strings.ContainsAny(s, "/\\") {
		return true
	}
	return !isValidDockerVolumeName(s)
}

func isValidDockerVolumeName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 {
			if !isAlphaNum {
				return false
			}
			continue
		}
		if !isAlphaNum && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func ensureMountSourceInsideWorkspace(source, workspaceFolder, label string) error {
	resolved, err := resolveMountHostPath(source, workspaceFolder)
	if err != nil {
		return fmt.Errorf("%s source %q is not a safe host path: %w", label, source, err)
	}
	rel, err := filepath.Rel(workspaceFolder, resolved)
	if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s source %q is outside the workspace root %q", label, source, workspaceFolder)
	}
	return nil
}

func resolveMountHostPath(source, workspaceFolder string) (string, error) {
	s := strings.TrimSpace(source)
	if s == "" {
		return "", errors.New("empty source")
	}
	switch {
	case strings.HasPrefix(s, "${localWorkspaceFolder}"):
		rest := strings.TrimPrefix(s, "${localWorkspaceFolder}")
		if rest != "" && !strings.HasPrefix(rest, "/") {
			return "", errors.New("${localWorkspaceFolder} must be followed by '/' or end of path")
		}
		if strings.Contains(rest, "$") {
			return "", errors.New("dynamic environment-variable host paths are not allowed")
		}
		rest = strings.TrimPrefix(rest, "/")
		return evalSymlinksBestEffort(filepath.Join(workspaceFolder, filepath.FromSlash(rest))), nil
	case strings.HasPrefix(s, "${workspaceFolder}"):
		rest := strings.TrimPrefix(s, "${workspaceFolder}")
		if rest != "" && !strings.HasPrefix(rest, "/") {
			return "", errors.New("${workspaceFolder} must be followed by '/' or end of path")
		}
		if strings.Contains(rest, "$") {
			return "", errors.New("dynamic environment-variable host paths are not allowed")
		}
		rest = strings.TrimPrefix(rest, "/")
		return evalSymlinksBestEffort(filepath.Join(workspaceFolder, filepath.FromSlash(rest))), nil
	case strings.Contains(s, "$"):
		// Allow literal '$' characters that come strictly from the workspace root path itself
		// (e.g. an absolute bind source inside a workspace named "repo$dollar"), while still
		// rejecting dynamic environment-variable syntax such as ${...} or $HOME.
		if filepath.IsAbs(s) && !strings.Contains(s, "${") {
			resolved := evalSymlinksBestEffort(filepath.Clean(s))
			if rel, err := filepath.Rel(workspaceFolder, resolved); err == nil && !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !strings.Contains(rel, "$") {
				return resolved, nil
			}
		}
		return "", errors.New("dynamic environment-variable host paths are not allowed")
	case strings.HasPrefix(s, "~"):
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		s = filepath.Join(home, strings.TrimPrefix(s, "~"))
	}
	if !filepath.IsAbs(s) {
		s = filepath.Join(workspaceFolder, s)
	}
	return evalSymlinksBestEffort(filepath.Clean(s)), nil
}

// evalSymlinksBestEffort resolves symlinks in the longest existing prefix of path
// so non-existent bind-mount targets can still be checked for containment.
func evalSymlinksBestEffort(path string) string {
	cur := filepath.Clean(path)
	const maxHops = 40
	for hop := 0; hop < maxHops; hop++ {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return resolved
		}
		prefix := cur
		var suffix []string
		followedSymlink := false
		for {
			if info, lerr := os.Lstat(prefix); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
				target, rerr := os.Readlink(prefix)
				if rerr != nil {
					return cur
				}
				if !filepath.IsAbs(target) {
					target = filepath.Join(filepath.Dir(prefix), target)
				}
				for i := len(suffix) - 1; i >= 0; i-- {
					target = filepath.Join(target, suffix[i])
				}
				cur = filepath.Clean(target)
				followedSymlink = true
				break
			}
			if resolved, err := filepath.EvalSymlinks(prefix); err == nil {
				for i := len(suffix) - 1; i >= 0; i-- {
					resolved = filepath.Join(resolved, suffix[i])
				}
				return resolved
			}
			parent := filepath.Dir(prefix)
			if parent == prefix {
				break
			}
			suffix = append(suffix, filepath.Base(prefix))
			prefix = parent
		}
		if !followedSymlink {
			return cur
		}
	}
	return cur
}

// stripJSONC removes // line comments, /* ... */ block comments, and trailing
// commas while preserving JSON string literals.
func stripJSONC(raw []byte) []byte {
	return stripTrailingCommas(stripJSONComments(raw))
}

func stripJSONComments(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == '/' && i+1 < len(raw) {
			switch raw[i+1] {
			case '/':
				for i < len(raw) && raw[i] != '\n' {
					i++
				}
				if i < len(raw) {
					out = append(out, raw[i])
				}
				continue
			case '*':
				i += 2
				for i+1 < len(raw) && (raw[i] != '*' || raw[i+1] != '/') {
					i++
				}
				i++ // skip the closing '/', the loop increment advances past it
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func stripTrailingCommas(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	inString := false
	escaped := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if inString {
			out = append(out, c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(raw) && isJSONWhitespace(raw[j]) {
				j++
			}
			if j < len(raw) && (raw[j] == '}' || raw[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}

func isJSONWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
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
	switch upperName {
	case "PATH", "HOME", "USER", "LOGNAME", "SHELL", "TERM", "TMPDIR", "TEMP", "TMP",
		"LANG", "LANGUAGE", "TZ", "NO_COLOR", "FORCE_COLOR", "CI",
		"DOCKER_HOST", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_CONFIG",
		"DOCKER_BUILDKIT", "COMPOSE_DOCKER_CLI_BUILD",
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
		if err := normalizeOverrideBuildPaths(cfg, dcDirResolved, resolvedFolder); err != nil {
			return nil, false, err
		}
		normalizeOverrideMountPaths(cfg, resolvedFolder)
	}
	return cfg, changed, nil
}

// normalizeOverrideBuildPaths rewrites relative Dockerfile and build context paths
// (and materializes implicit default Dockerfile/context paths when a build section or
// top-level context is present) to canonical absolute paths anchored at dcDirResolved
// before writing an --override-config file in os.TempDir(), preserving .devcontainer
// relative-path semantics.
func normalizeOverrideBuildPaths(cfg map[string]any, dcDirResolved, workspaceFolder string) error {
	ensureInsideWorkspace := func(resolved, field string) error {
		rel, err := filepath.Rel(workspaceFolder, resolved)
		if err != nil || filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("%s %q resolves outside workspace root %q", field, resolved, workspaceFolder)
		}
		return nil
	}

	resolveRel := func(raw any) (string, bool) {
		s, ok := raw.(string)
		if !ok {
			return "", false
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" || filepath.IsAbs(trimmed) {
			return "", false
		}
		candidate := filepath.Clean(filepath.Join(dcDirResolved, filepath.FromSlash(trimmed)))
		return evalSymlinksBestEffort(candidate), true
	}

	defaultDockerfile := evalSymlinksBestEffort(filepath.Join(dcDirResolved, "Dockerfile"))
	hasTopDockerFile := false
	if abs, ok := resolveRel(cfg["dockerFile"]); ok {
		if err := ensureInsideWorkspace(abs, "dockerFile"); err != nil {
			return err
		}
		cfg["dockerFile"] = abs
		hasTopDockerFile = true
	} else if s, ok := cfg["dockerFile"].(string); ok && strings.TrimSpace(s) != "" {
		hasTopDockerFile = true
	}
	hasTopContext := false
	if abs, ok := resolveRel(cfg["context"]); ok {
		if err := ensureInsideWorkspace(abs, "context"); err != nil {
			return err
		}
		cfg["context"] = abs
		hasTopContext = true
	} else if s, ok := cfg["context"].(string); ok && strings.TrimSpace(s) != "" {
		hasTopContext = true
	}
	if hasTopDockerFile && !hasTopContext {
		// Per Dev Container Specification, omitted context defaults to "." relative to devcontainer.json.
		if err := ensureInsideWorkspace(dcDirResolved, "context (default)"); err != nil {
			return err
		}
		cfg["context"] = dcDirResolved
	} else if hasTopContext && !hasTopDockerFile {
		if err := ensureInsideWorkspace(defaultDockerfile, "default Dockerfile"); err != nil {
			return err
		}
		cfg["dockerFile"] = defaultDockerfile
	}

	if buildMap, ok := cfg["build"].(map[string]any); ok {
		hasBuildDockerFile := false
		for _, key := range []string{"dockerfile", "dockerFile"} {
			if abs, ok := resolveRel(buildMap[key]); ok {
				if err := ensureInsideWorkspace(abs, "build."+key); err != nil {
					return err
				}
				buildMap[key] = abs
				hasBuildDockerFile = true
			} else if s, ok := buildMap[key].(string); ok && strings.TrimSpace(s) != "" {
				hasBuildDockerFile = true
			}
		}
		hasBuildContext := false
		if abs, ok := resolveRel(buildMap["context"]); ok {
			if err := ensureInsideWorkspace(abs, "build.context"); err != nil {
				return err
			}
			buildMap["context"] = abs
			hasBuildContext = true
		} else if s, ok := buildMap["context"].(string); ok && strings.TrimSpace(s) != "" {
			hasBuildContext = true
		}
		if !hasBuildDockerFile && !hasTopDockerFile {
			if err := ensureInsideWorkspace(defaultDockerfile, "build.dockerfile (default)"); err != nil {
				return err
			}
			buildMap["dockerfile"] = defaultDockerfile
		}
		if !hasBuildContext {
			// Per Dev Container Specification, omitted build.context defaults to "." relative to devcontainer.json.
			if err := ensureInsideWorkspace(dcDirResolved, "build.context (default)"); err != nil {
				return err
			}
			buildMap["context"] = dcDirResolved
		}
	}
	return nil
}

// normalizeOverrideMountPaths rebases relative bind/mount host paths in mounts,
// workspaceMount, and runArgs to canonical absolute paths anchored at workspaceFolder
// so an --override-config file written to os.TempDir() cannot resolve relative sources
// against /tmp or an unexpected process cwd.
func normalizeOverrideMountPaths(cfg map[string]any, workspaceFolder string) {
	if list, ok := cfg["mounts"].([]any); ok {
		for i, item := range list {
			switch v := item.(type) {
			case string:
				if rebased, changed := rebaseMountString(v, workspaceFolder); changed {
					list[i] = rebased
				}
			case map[string]any:
				rebaseMountMap(v, workspaceFolder)
			}
		}
	}
	if spec, ok := cfg["workspaceMount"].(string); ok {
		if rebased, changed := rebaseMountString(spec, workspaceFolder); changed {
			cfg["workspaceMount"] = rebased
		}
	}
	if list, ok := cfg["runArgs"].([]any); ok {
		for i := 0; i < len(list); i++ {
			arg, ok := list[i].(string)
			if !ok {
				continue
			}
			name, value, hasValue, err := splitDockerFlag(arg)
			if err != nil || name == "" {
				continue
			}
			switch name {
			case "-v", "--volume":
				if hasValue {
					if rebased, changed := rebaseVolumeSpec(value, workspaceFolder); changed {
						list[i] = replaceDockerFlagValue(arg, value, rebased)
					}
				} else if i+1 < len(list) {
					if nextVal, ok := list[i+1].(string); ok {
						if rebased, changed := rebaseVolumeSpec(nextVal, workspaceFolder); changed {
							list[i+1] = rebased
						}
					}
					i++
				}
			case "--mount":
				if hasValue {
					if rebased, changed := rebaseMountString(value, workspaceFolder); changed {
						list[i] = replaceDockerFlagValue(arg, value, rebased)
					}
				} else if i+1 < len(list) {
					if nextVal, ok := list[i+1].(string); ok {
						if rebased, changed := rebaseMountString(nextVal, workspaceFolder); changed {
							list[i+1] = rebased
						}
					}
					i++
				}
			case "--pid", "--net", "--network", "--ipc", "--uts", "--userns", "--cgroupns",
				"--security-opt", "--cap-add", "-e", "-l", "-u", "-w", "-h", "-m", "-c", "-p", "-a":
				if !hasValue && i+1 < len(list) {
					i++
				}
			}
		}
	}
}

func isRelativeMountHostSource(source string) bool {
	s := strings.TrimSpace(source)
	if s == "" || filepath.IsAbs(s) {
		return false
	}
	if strings.HasPrefix(s, "${localWorkspaceFolder}") || strings.HasPrefix(s, "${workspaceFolder}") {
		return false
	}
	return !strings.Contains(s, "$")
}

func rebaseMountMap(m map[string]any, workspaceFolder string) {
	var mountType, sourceVal, srcVal string
	var sourceKeys []string
	for k, rawVal := range m {
		s, ok := rawVal.(string)
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "type":
			mountType = strings.ToLower(strings.TrimSpace(s))
		case "source":
			sourceKeys = append(sourceKeys, k)
			if sourceVal == "" {
				sourceVal = strings.TrimSpace(s)
			}
		case "src":
			sourceKeys = append(sourceKeys, k)
			if srcVal == "" {
				srcVal = strings.TrimSpace(s)
			}
		}
	}
	effectiveSource := sourceVal
	if effectiveSource == "" {
		effectiveSource = srcVal
	}
	if len(sourceKeys) == 0 || effectiveSource == "" || (mountType == "volume" && !isHostPathLike(effectiveSource)) {
		return
	}
	if (mountType == "bind" || isHostPathLike(effectiveSource)) && isRelativeMountHostSource(effectiveSource) {
		if resolved, err := resolveMountHostPath(effectiveSource, workspaceFolder); err == nil {
			for _, k := range sourceKeys {
				m[k] = resolved
			}
		}
	}
}

func rebaseMountString(spec, workspaceFolder string) (string, bool) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return spec, false
	}
	if strings.Contains(trimmed, "=") {
		if fields, _, err := parseCommaFields(spec); err == nil && hasRecognizedMountKey(fields) {
			return rebaseCommaMountSpec(spec, workspaceFolder)
		}
	}
	return rebaseVolumeSpec(spec, workspaceFolder)
}

func rebaseCommaMountSpec(spec, workspaceFolder string) (string, bool) {
	fields, parts, err := parseCommaFields(spec)
	if err != nil {
		return spec, false
	}
	mountType := strings.ToLower(strings.TrimSpace(fields["type"]))
	source := strings.TrimSpace(fields["source"])
	if source == "" {
		source = strings.TrimSpace(fields["src"])
	}
	if source == "" || (mountType == "volume" && !isHostPathLike(source)) {
		return spec, false
	}
	if (mountType != "bind" && !isHostPathLike(source)) || !isRelativeMountHostSource(source) {
		return spec, false
	}
	resolved, err := resolveMountHostPath(source, workspaceFolder)
	if err != nil {
		return spec, false
	}
	changed := false
	for i, part := range parts {
		idx := strings.IndexByte(part, '=')
		if idx < 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(part[:idx]))
		if key == "source" || key == "src" {
			parts[i] = part[:idx+1] + resolved
			changed = true
		}
	}
	if !changed {
		return spec, false
	}
	var buf strings.Builder
	w := csv.NewWriter(&buf)
	if err := w.Write(parts); err != nil {
		return spec, false
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return spec, false
	}
	return strings.TrimSuffix(buf.String(), "\n"), true
}

func rebaseVolumeSpec(spec, workspaceFolder string) (string, bool) {
	trimmed := strings.TrimSpace(spec)
	colon := strings.IndexByte(trimmed, ':')
	if colon <= 0 {
		return spec, false
	}
	source := strings.TrimSpace(trimmed[:colon])
	if !isHostPathLike(source) || !isRelativeMountHostSource(source) {
		return spec, false
	}
	resolved, err := resolveMountHostPath(source, workspaceFolder)
	if err != nil {
		return spec, false
	}
	return resolved + trimmed[colon:], true
}

func replaceDockerFlagValue(arg, oldVal, newVal string) string {
	trimmed := strings.TrimSpace(arg)
	if strings.HasSuffix(trimmed, oldVal) {
		return trimmed[:len(trimmed)-len(oldVal)] + newVal
	}
	return arg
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
