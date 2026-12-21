package runtime

import (
	"encoding/csv"
	"path/filepath"
	"strings"
)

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
