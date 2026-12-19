package security

import "strings"

// MergeEnvPairs returns a copy of base with KEY=VALUE entries from overrides
// replacing any matching keys in-place (deduplicating repeated keys in base)
// and appending new keys in deterministic order.
func MergeEnvPairs(base, overrides []string) []string {
	//Why: Unix getenv() returns the first matching KEY= entry; replacing in-place and
	// deduplicating guarantees overrides (such as isolated HOME or GIT_TERMINAL_PROMPT)
	// always win regardless of host environment ordering.
	overrideVal := make(map[string]string, len(overrides))
	overrideOrder := make([]string, 0, len(overrides))
	for _, pair := range overrides {
		key, _, ok := strings.Cut(pair, "=")
		if !ok || key == "" {
			continue
		}
		if _, seen := overrideVal[key]; !seen {
			overrideOrder = append(overrideOrder, key)
		}
		overrideVal[key] = pair
	}

	out := make([]string, 0, len(base)+len(overrideOrder))
	emitted := make(map[string]bool, len(base)+len(overrideOrder))
	for _, entry := range base {
		if key, _, ok := strings.Cut(entry, "="); ok && key != "" {
			if emitted[key] {
				continue
			}
			emitted[key] = true
			if val, override := overrideVal[key]; override {
				out = append(out, val)
				continue
			}
		}
		out = append(out, entry)
	}
	for _, key := range overrideOrder {
		if !emitted[key] {
			out = append(out, overrideVal[key])
		}
	}
	return out
}

// SetEnvPairs applies [key, value] pairs onto base with exact-key deduplication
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
