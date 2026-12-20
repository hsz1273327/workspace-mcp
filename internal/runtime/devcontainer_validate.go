package runtime

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
