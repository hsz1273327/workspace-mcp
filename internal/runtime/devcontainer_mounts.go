package runtime

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
)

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

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isDockerShortVolumeOptions reports whether s is a valid comma-separated list of
// Docker short-syntax volume mount options (e.g. "ro", "rw,z", "ro,nocopy,rprivate").
func isDockerShortVolumeOptions(s string) bool {
	if s == "" {
		return false
	}
	for _, opt := range strings.Split(s, ",") {
		switch strings.TrimSpace(opt) {
		case "ro", "rw", "z", "Z", "delegated", "cached", "consistent", "nocopy",
			"private", "rprivate", "shared", "rshared", "slave", "rslave":
		default:
			return false
		}
	}
	return true
}

// splitVolumeSpec splits a Docker short-syntax volume/mount spec ("source:target[:opts]")
// into its source component and the byte index of the source/target separator colon.
// Why: Splitting blindly on the first ':' misparses Windows drive-letter bind mounts
// such as "C:\outside:/mnt" as named volume "C", bypassing host-path containment checks.
func splitVolumeSpec(trimmed string) (source string, sepIdx int, ok bool) {
	if trimmed == "" {
		return "", -1, false
	}
	searchFrom := 0
	//Why: Only skip a leading "X:" drive-letter colon when a subsequent ':' exists
	// AND the spec is not a non-Windows single-letter named volume with short-syntax
	// options (e.g. "a:/data:ro" or "a:/data:rw,z"). Keep drive-prefix parsing
	// (fail-closed) on Windows and whenever the suffix after the second ':' is not a
	// valid Docker short-syntax option list (so "C:/outside:/mnt" and
	// "C:/outside:/mnt:ro" remain rejected everywhere).
	if hasWindowsDrivePrefix(trimmed) {
		if nextColon := strings.IndexByte(trimmed[2:], ':'); nextColon >= 0 {
			target := trimmed[2 : 2+nextColon]
			suffix := trimmed[2+nextColon+1:]
			isSingleLetterNamedWithOpts := goruntime.GOOS != "windows" &&
				strings.HasPrefix(target, "/") &&
				isDockerShortVolumeOptions(suffix)
			if !isSingleLetterNamedWithOpts {
				searchFrom = 2
			}
		}
	}
	relIdx := strings.IndexByte(trimmed[searchFrom:], ':')
	if relIdx < 0 {
		return "", -1, false
	}
	sepIdx = searchFrom + relIdx
	return strings.TrimSpace(trimmed[:sepIdx]), sepIdx, true
}

func volumeSource(spec string) string {
	trimmed := strings.TrimSpace(spec)
	source, _, _ := splitVolumeSpec(trimmed)
	return source
}

func isHostPathLike(source string) bool {
	s := strings.TrimSpace(source)
	if s == "" {
		return false
	}
	if hasWindowsDrivePrefix(s) || strings.HasPrefix(s, `\\`) {
		return true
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
	//Why: On non-Windows hosts (and on Windows for drive-relative paths like "C:foo" or
	// single-leading-separator rooted paths like "\outside", "/outside", "\??\C:\outside"),
	// filepath.IsAbs returns false even though Windows/devcontainer CLI resolves them against
	// a drive root or device namespace; reject them fail-closed before filepath.Join can
	// misclassify them as workspace-relative.
	if (hasWindowsDrivePrefix(s) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`)) && !filepath.IsAbs(s) {
		return "", errors.New("rooted, drive-prefixed, or UNC host paths without an absolute host root are not allowed")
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
	if hasWindowsDrivePrefix(s) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, `\`) {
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
	source, colon, ok := splitVolumeSpec(trimmed)
	if !ok || colon <= 0 {
		return spec, false
	}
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
