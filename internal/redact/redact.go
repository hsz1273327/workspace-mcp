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
//     standard url.QueryEscape / url.PathEscape (case-insensitive percent-hex),
//     standard Base64 (for secrets >= 4 bytes), and standard json.Marshal
//     string escaping.
//   - Arbitrary multi-layer or nested mixed encodings (e.g. double/triple
//     JSON-in-URL-in-JSON) are explicitly outside this contract.
//
// Redactor is safe for concurrent use.
type Redactor struct {
	mu       sync.RWMutex
	variants []redactorVariant
	marker   string
}

type redactorVariant struct {
	value            string
	percentHexInsens bool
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

	seen := make(map[redactorVariant]struct{}, len(r.variants)+len(values)*4)
	for _, v := range r.variants {
		seen[v] = struct{}{}
	}
	//Why: Copy-on-write publishes an immutable snapshot slice so concurrent
	// Scrub* readers never race with AddValues sorting or appending.
	next := make([]redactorVariant, len(r.variants), len(r.variants)+len(values)*4)
	copy(next, r.variants)
	added := false
	for _, raw := range values {
		if raw == "" {
			continue
		}
		for _, variant := range expandVariants(raw) {
			if variant.value == "" {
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
			if len(next[i].value) != len(next[j].value) {
				return len(next[i].value) > len(next[j].value)
			}
			if next[i].value != next[j].value {
				return next[i].value < next[j].value
			}
			return next[i].percentHexInsens && !next[j].percentHexInsens
		})
		marker := selectSafePlaceholder(next)
		r.variants = next
		r.marker = marker
	}
}

func selectSafePlaceholder(variants []redactorVariant) string {
	for _, cand := range fallbackPlaceholders {
		if isSafePlaceholder(cand, variants) {
			return cand
		}
	}
	//Why: Never fall back to an empty marker, which can concatenate surrounding
	// characters to synthesize a registered secret. Pick a deterministic rune
	// disjoint from all registered variants so a 3-rune marker cannot collide in
	// either direction and always terminates in bounded time.
	used := make(map[rune]struct{})
	for _, v := range variants {
		for _, r := range v.value {
			used[r] = struct{}{}
		}
	}
	for r := rune(0x2588); r <= 0x25FF; r++ {
		if _, ok := used[r]; !ok {
			cand := string([]rune{r, r, r})
			if isSafePlaceholder(cand, variants) {
				return cand
			}
		}
	}
	for r := rune(0xE000); r <= 0xF8FF; r++ {
		if _, ok := used[r]; !ok {
			cand := string([]rune{r, r, r})
			if isSafePlaceholder(cand, variants) {
				return cand
			}
		}
	}
	return "\uFFFD"
}

func isSafePlaceholder(cand string, variants []redactorVariant) bool {
	if containsAnyVariant(cand, variants) {
		return false
	}
	for _, v := range variants {
		if strings.Contains(v.value, cand) {
			return false
		}
	}
	return true
}

func containsAnyVariant(s string, variants []redactorVariant) bool {
	for pos := 0; pos < len(s); pos++ {
		for _, v := range variants {
			if matchesVariantAt(s, pos, v) {
				return true
			}
		}
	}
	return false
}

func expandVariants(secret string) []redactorVariant {
	qe := url.QueryEscape(secret)
	pe := url.PathEscape(secret)
	out := []redactorVariant{
		{value: secret},
		{value: qe, percentHexInsens: strings.ContainsRune(qe, '%')},
		{value: pe, percentHexInsens: strings.ContainsRune(pe, '%')},
	}
	//Why: Only generate Base64 variants for secrets >= 4 bytes to avoid scrubbing
	// short common ASCII substrings when tiny test tokens are registered.
	if len(secret) >= 4 {
		out = append(out,
			redactorVariant{value: base64.StdEncoding.EncodeToString([]byte(secret))},
			redactorVariant{value: base64.RawStdEncoding.EncodeToString([]byte(secret))},
			redactorVariant{value: base64.URLEncoding.EncodeToString([]byte(secret))},
			redactorVariant{value: base64.RawURLEncoding.EncodeToString([]byte(secret))},
		)
	}
	if encoded, err := json.Marshal(secret); err == nil && len(encoded) >= 2 {
		inner := string(encoded[1 : len(encoded)-1])
		if inner != secret {
			out = append(out, redactorVariant{value: inner})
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

func scrubRawSpans(s string, variants []redactorVariant, marker string) string {
	var hits []redactSpan
	for pos := 0; pos < len(s); pos++ {
		for _, v := range variants {
			if matchesVariantAt(s, pos, v) {
				hits = append(hits, redactSpan{start: pos, end: pos + len(v.value)})
				break
			}
		}
	}
	return applyMergedSpans(s, hits, marker)
}

func matchesVariantAt(s string, pos int, v redactorVariant) bool {
	if v.value == "" || len(v.value) > len(s)-pos {
		return false
	}
	if !v.percentHexInsens {
		return strings.HasPrefix(s[pos:], v.value)
	}
	//Why: RFC 3986 percent-encoding hex digits are case-insensitive; matching
	// only the two hex digits after '%' case-insensitively covers mixed-case
	// encodings (e.g. %2f...%2B) while keeping literal secret characters exact.
	sub := s[pos : pos+len(v.value)]
	for i := 0; i < len(v.value); i++ {
		if v.value[i] == '%' && i+2 < len(v.value) && isHexDigit(v.value[i+1]) && isHexDigit(v.value[i+2]) {
			if sub[i] != '%' || !eqHexFold(sub[i+1], v.value[i+1]) || !eqHexFold(sub[i+2], v.value[i+2]) {
				return false
			}
			i += 2
			continue
		}
		if sub[i] != v.value[i] {
			return false
		}
	}
	return true
}

func eqHexFold(a, b byte) bool {
	return lowerHexByte(a) == lowerHexByte(b)
}

func lowerHexByte(c byte) byte {
	if c >= 'A' && c <= 'F' {
		return c + ('a' - 'A')
	}
	return c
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

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
