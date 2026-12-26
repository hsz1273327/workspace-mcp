package redact

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Placeholder replaces scrubbed secret occurrences when it does not collide
// with any registered secret variant.
const Placeholder = "[REDACTED]"

var fallbackPlaceholders = []string{
	Placeholder,
	"[***]",
	"[---]",
	"[...]",
	"***",
	"###",
	"\u2588\u2588\u2588",
}

// Redactor scrubs registered secret values as a defense-in-depth layer.
//
// Contract boundary:
//   - Primary defense is at the source: callers must not interpolate secret
//     headers or raw upstream responses into error messages or logs.
//   - Redactor covers common single-layer representations: raw literal,
//     standard url.QueryEscape / url.PathEscape (upper and lowercase hex),
//     standard Base64 (for secrets >= 4 bytes), and standard json.Marshal
//     string escaping.
//   - Arbitrary multi-layer or nested mixed encodings (e.g. double/triple
//     JSON-in-URL-in-JSON) are explicitly outside this contract.
//
// Redactor is safe for concurrent use.
type Redactor struct {
	mu       sync.RWMutex
	variants []string
	marker   string
}

// New creates a Redactor initialized with the provided secret values.
func New(values ...string) *Redactor {
	r := &Redactor{}
	r.AddValues(values...)
	return r
}

// AddValues registers non-empty secret values and precomputes single-layer
// encoding variants (raw, URL query/path escape, Base64, JSON escape).
func (r *Redactor) AddValues(values ...string) {
	if r == nil || len(values) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	seen := make(map[string]struct{}, len(r.variants)+len(values)*4)
	for _, v := range r.variants {
		seen[v] = struct{}{}
	}
	//Why: Copy-on-write publishes an immutable snapshot slice so concurrent
	// Scrub* readers never race with AddValues sorting or appending.
	next := make([]string, len(r.variants), len(r.variants)+len(values)*4)
	copy(next, r.variants)
	added := false
	for _, raw := range values {
		if raw == "" {
			continue
		}
		for _, variant := range expandVariants(raw) {
			if variant == "" {
				continue
			}
			if _, ok := seen[variant]; ok {
				continue
			}
			seen[variant] = struct{}{}
			next = append(next, variant)
			added = true
		}
	}
	if added {
		//Why: Longest-first ordering avoids partial matches leaving secret fragments behind.
		sort.Slice(next, func(i, j int) bool {
			if len(next[i]) != len(next[j]) {
				return len(next[i]) > len(next[j])
			}
			return next[i] < next[j]
		})
		marker := selectSafePlaceholder(next)
		r.variants = next
		r.marker = marker
	}
}

func selectSafePlaceholder(variants []string) string {
	for _, cand := range fallbackPlaceholders {
		if !containsAnyVariant(cand, variants) {
			return cand
		}
	}
	//Why: Empty string is guaranteed to contain no non-empty registered variant.
	return ""
}

func containsAnyVariant(s string, variants []string) bool {
	for _, v := range variants {
		if v != "" && strings.Contains(s, v) {
			return true
		}
	}
	return false
}

func expandVariants(secret string) []string {
	qe := url.QueryEscape(secret)
	pe := url.PathEscape(secret)
	out := []string{
		secret,
		qe,
		lowercasePercentHex(qe),
		pe,
		lowercasePercentHex(pe),
	}
	//Why: Only generate Base64 variants for secrets >= 4 bytes to avoid scrubbing
	// short common ASCII substrings when tiny test tokens are registered.
	if len(secret) >= 4 {
		out = append(out,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			base64.RawStdEncoding.EncodeToString([]byte(secret)),
			base64.URLEncoding.EncodeToString([]byte(secret)),
			base64.RawURLEncoding.EncodeToString([]byte(secret)),
		)
	}
	if encoded, err := json.Marshal(secret); err == nil && len(encoded) >= 2 {
		inner := string(encoded[1 : len(encoded)-1])
		if inner != secret {
			out = append(out, inner)
		}
	}
	return out
}

// ScrubString replaces all registered single-layer secret variants in s in a
// single pass, merging overlapping matches so no secret fragments remain.
func (r *Redactor) ScrubString(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	variants := r.variants
	marker := r.marker
	r.mu.RUnlock()
	if len(variants) == 0 {
		return s
	}
	return scrubRawSpans(s, variants, marker)
}

// ScrubBytes replaces all registered single-layer secret variants in b.
func (r *Redactor) ScrubBytes(b []byte) []byte {
	if r == nil || len(b) == 0 {
		return b
	}
	in := string(b)
	out := r.ScrubString(in)
	if out == in {
		return b
	}
	return []byte(out)
}

type redactSpan struct{ start, end int }

func scrubRawSpans(s string, variants []string, marker string) string {
	var hits []redactSpan
	for pos := 0; pos < len(s); pos++ {
		for _, v := range variants {
			if v != "" && len(v) <= len(s)-pos && strings.HasPrefix(s[pos:], v) {
				hits = append(hits, redactSpan{start: pos, end: pos + len(v)})
				break
			}
		}
	}
	return applyMergedSpans(s, hits, marker)
}

func applyMergedSpans(s string, hits []redactSpan, marker string) string {
	if len(hits) == 0 {
		return s
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].start != hits[j].start {
			return hits[i].start < hits[j].start
		}
		return hits[i].end > hits[j].end
	})
	merged := hits[:0]
	//Why: Use >= so adjacent non-overlapping secrets stay distinct placeholders,
	// while strictly overlapping spans still merge without leaving fragments.
	for _, h := range hits {
		if len(merged) == 0 || h.start >= merged[len(merged)-1].end {
			merged = append(merged, h)
		} else if h.end > merged[len(merged)-1].end {
			merged[len(merged)-1].end = h.end
		}
	}
	var b strings.Builder
	b.Grow(len(s))
	cursor := 0
	for _, h := range merged {
		b.WriteString(s[cursor:h.start])
		b.WriteString(marker)
		cursor = h.end
	}
	b.WriteString(s[cursor:])
	return b.String()
}

// lowercasePercentHex converts only the two hex digits following '%' to lowercase
// while preserving literal secret characters verbatim.
// Why: RFC 3986 percent-encoding hex digits are case-insensitive; proxies may
// echo %2f instead of Go's uppercase %2F.
func lowercasePercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	b := []byte(s)
	changed := false
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexDigit(b[i+1]) && isHexDigit(b[i+2]) {
			if b[i+1] >= 'A' && b[i+1] <= 'F' {
				b[i+1] += 'a' - 'A'
				changed = true
			}
			if b[i+2] >= 'A' && b[i+2] <= 'F' {
				b[i+2] += 'a' - 'A'
				changed = true
			}
			i += 2
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
