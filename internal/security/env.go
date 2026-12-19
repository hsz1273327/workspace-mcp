package security

import (
	"runtime"
	"strings"
)

func envKeyNorm(key string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(key)
	}
	return key
}

// MergeEnvPairs returns a copy of base with KEY=VALUE entries from overrides
// replacing any matching keys in-place (deduplicating repeated keys in base
// using deterministic first-occurrence order, case-insensitively on Windows)
// and appending new keys in deterministic order.
func MergeEnvPairs(base, overrides []string) []string {
	//Why: Keep deterministic first-occurrence deduplication (matching Unix getenv()
	// lookup order) while normalizing keys case-insensitively on Windows so an
	// override always replaces any casing variant and leaves no shadowing duplicate.
	overrideVal := make(map[string]string, len(overrides))
	overrideOrder := make([]string, 0, len(overrides))
	for _, pair := range overrides {
		key, _, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			continue
		}
		nk := envKeyNorm(key)
		if _, seen := overrideVal[nk]; !seen {
			overrideOrder = append(overrideOrder, nk)
		}
		overrideVal[nk] = pair
	}

	out := make([]string, 0, len(base)+len(overrideOrder))
	emitted := make(map[string]bool, len(base)+len(overrideOrder))
	for _, entry := range base {
		if key, _, ok := strings.Cut(entry, "="); ok && key != "" {
			nk := envKeyNorm(key)
			if emitted[nk] {
				continue
			}
			emitted[nk] = true
			if val, override := overrideVal[nk]; override {
				out = append(out, val)
				continue
			}
		}
		out = append(out, entry)
	}
	for _, nk := range overrideOrder {
		if !emitted[nk] {
			out = append(out, overrideVal[nk])
		}
	}
	return out
}

// SetEnvPairs applies [key, value] pairs onto base with key deduplication
// and deterministic ordering. Directly compatible with SafeGitEnvPairs().
func SetEnvPairs(base []string, pairs [][2]string) []string {
	overrides := make([]string, 0, len(pairs))
	for _, kv := range pairs {
		if kv[0] == "" {
			continue
		}
		overrides = append(overrides, kv[0]+"="+kv[1])
	}
	return MergeEnvPairs(base, overrides)
}
