package runtime

import (
	"encoding/csv"
	"fmt"
	"path/filepath"
	"strings"
)

// normalizeOverrideMountPaths rebases relative bind/mount host paths in mounts,
// workspaceMount, and runArgs to canonical absolute paths anchored at workspaceFolder
// so an --override-config file written to os.TempDir() cannot resolve relative sources
// against /tmp or an unexpected process cwd.
func normalizeOverrideMountPaths(cfg map[string]any, workspaceFolder string) error {
	if list, ok := cfg["mounts"].([]any); ok {
		for i, item := range list {
			switch v := item.(type) {
			case string:
				rebased, changed, err := rebaseMountString(v, workspaceFolder)
				if err != nil {
					return err
				}
				if changed {
					list[i] = rebased
				}
			case map[string]any:
				if err := rebaseMountMap(v, workspaceFolder); err != nil {
					return err
				}
			}
		}
	}
	if spec, ok := cfg["workspaceMount"].(string); ok {
		rebased, changed, err := rebaseMountString(spec, workspaceFolder)
		if err != nil {
			return err
		}
		if changed {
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
					rebased, changed, err := rebaseVolumeSpec(value, workspaceFolder)
					if err != nil {
						return err
					}
					if changed {
						list[i] = replaceDockerFlagValue(arg, value, rebased)
					}
				} else if i+1 < len(list) {
					if nextVal, ok := list[i+1].(string); ok {
						rebased, changed, err := rebaseVolumeSpec(nextVal, workspaceFolder)
						if err != nil {
							return err
						}
						if changed {
							list[i+1] = rebased
						}
					}
					i++
				}
			case "--mount":
				if hasValue {
					rebased, changed, err := rebaseMountString(value, workspaceFolder)
					if err != nil {
						return err
					}
					if changed {
						list[i] = replaceDockerFlagValue(arg, value, rebased)
					}
				} else if i+1 < len(list) {
					if nextVal, ok := list[i+1].(string); ok {
						rebased, changed, err := rebaseMountString(nextVal, workspaceFolder)
						if err != nil {
							return err
						}
						if changed {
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
	return nil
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

func rebaseMountMap(m map[string]any, workspaceFolder string) error {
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
		return nil
	}
	if (mountType == "bind" || isHostPathLike(effectiveSource)) && isRelativeMountHostSource(effectiveSource) {
		//Why: Re-check workspace containment during normalization so a symlink swap between
		// validation and override serialization cannot write an outside-workspace path.
		resolved, err := resolveAndContainMountHostPath(effectiveSource, workspaceFolder, "mount")
		if err != nil {
			return err
		}
		for _, k := range sourceKeys {
			m[k] = resolved
		}
	}
	return nil
}

func rebaseMountString(spec, workspaceFolder string) (string, bool, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return spec, false, nil
	}
	if strings.Contains(trimmed, "=") {
		fields, _, err := parseCommaFields(spec)
		if err != nil {
			if looksLikeKeyValueMountSpec(trimmed) {
				return spec, false, fmt.Errorf("invalid mount specification %q: %w", spec, err)
			}
		} else if hasRecognizedMountKey(fields) {
			return rebaseCommaMountSpec(spec, workspaceFolder)
		}
	}
	return rebaseVolumeSpec(spec, workspaceFolder)
}

func looksLikeKeyValueMountSpec(trimmed string) bool {
	lower := strings.ToLower(trimmed)
	for _, prefix := range []string{"type=", "source=", "src=", "target=", "dst=", "destination="} {
		if strings.HasPrefix(lower, prefix) || strings.Contains(lower, ","+prefix) {
			return true
		}
	}
	return false
}

func rebaseCommaMountSpec(spec, workspaceFolder string) (string, bool, error) {
	fields, parts, err := parseCommaFields(spec)
	if err != nil {
		return spec, false, err
	}
	mountType := strings.ToLower(strings.TrimSpace(fields["type"]))
	source := strings.TrimSpace(fields["source"])
	if source == "" {
		source = strings.TrimSpace(fields["src"])
	}
	if source == "" || (mountType == "volume" && !isHostPathLike(source)) {
		return spec, false, nil
	}
	if (mountType != "bind" && !isHostPathLike(source)) || !isRelativeMountHostSource(source) {
		return spec, false, nil
	}
	resolved, err := resolveAndContainMountHostPath(source, workspaceFolder, "mount")
	if err != nil {
		return spec, false, err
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
		return spec, false, nil
	}
	var buf strings.Builder
	w := csv.NewWriter(&buf)
	if err := w.Write(parts); err != nil {
		return spec, false, err
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return spec, false, err
	}
	return strings.TrimSuffix(buf.String(), "\n"), true, nil
}

func rebaseVolumeSpec(spec, workspaceFolder string) (string, bool, error) {
	trimmed := strings.TrimSpace(spec)
	source, colon, ok := splitVolumeSpec(trimmed)
	if !ok || colon <= 0 {
		return spec, false, nil
	}
	if !isHostPathLike(source) || !isRelativeMountHostSource(source) {
		return spec, false, nil
	}
	resolved, err := resolveAndContainMountHostPath(source, workspaceFolder, "runArgs volume")
	if err != nil {
		return spec, false, err
	}
	return resolved + trimmed[colon:], true, nil
}

func replaceDockerFlagValue(arg, oldVal, newVal string) string {
	trimmed := strings.TrimSpace(arg)
	if strings.HasSuffix(trimmed, oldVal) {
		return trimmed[:len(trimmed)-len(oldVal)] + newVal
	}
	return arg
}
