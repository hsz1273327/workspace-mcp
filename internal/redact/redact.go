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

// Redactor scrubs registered secret values across raw, URL-encoded, Base64,
// and JSON-escaped representations. It is safe for concurrent use.
type Redactor struct {
	mu       sync.RWMutex
	variants []string
	replacer *strings.Replacer
}

// New creates an empty Redactor.
func New(values ...string) *Redactor {
	r := &Redactor{}
	r.AddValues(values...)
	return r
}

// AddValues registers non-empty secret values and precomputes encoding variants.
// Why: Sideload HTTP errors and upstream responses can echo credentials in URL-encoded,
// Base64 (e.g. Basic auth), or JSON-escaped forms; scrubbing all variants prevents leaks.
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
	//Why: Copy-on-write publishes an immutable snapshot slice and replacer so concurrent
	// Scrub* readers never race with AddValues sorting or appending to the backing array.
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
		oldnew := make([]string, 0, len(next)*2)
		for _, v := range next {
			oldnew = append(oldnew, v, marker)
		}
		r.variants = next
		//Why: Single-pass strings.NewReplacer never re-scans replacement markers,
		// preventing cascading rewrites or secret leakage through Placeholder.
		r.replacer = strings.NewReplacer(oldnew...)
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
	rfc := percentEncodeRFC3986(secret)
	uriComp := percentEncodeURIComponent(secret)
	out := []string{
		secret,
		qe,
		lowercasePercentHex(qe),
		pe,
		lowercasePercentHex(pe),
		rfc,
		lowercasePercentHex(rfc),
		uriComp,
		lowercasePercentHex(uriComp),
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

// ScrubString replaces all registered secret variants in s in a single pass.
func (r *Redactor) ScrubString(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	repl := r.replacer
	r.mu.RUnlock()
	if repl == nil {
		return s
	}
	return repl.Replace(s)
}

// ScrubBytes replaces all registered secret variants in b in a single pass.
func (r *Redactor) ScrubBytes(b []byte) []byte {
	if r == nil || len(b) == 0 {
		return b
	}
	r.mu.RLock()
	repl := r.replacer
	r.mu.RUnlock()
	if repl == nil {
		return b
	}
	in := string(b)
	out := repl.Replace(in)
	if out == in {
		return b
	}
	return []byte(out)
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

// percentEncodeRFC3986 percent-encodes every byte outside RFC 3986 unreserved
// characters (A-Za-z0-9-._~) using uppercase hex digits.
// Why: Go's url.QueryEscape uses '+' for spaces and url.PathEscape leaves
// sub-delims like '+', '=', '&', ':', '@' literal; upstream proxies using
// strict RFC 3986 percent-encoding would otherwise bypass both variants.
func percentEncodeRFC3986(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isRFC3986Unreserved(c) {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUpper[c>>4])
		b.WriteByte(hexUpper[c&0x0f])
	}
	return b.String()
}

// percentEncodeURIComponent matches JavaScript encodeURIComponent semantics
// (leaving A-Za-z0-9-_.!~*'() literal and percent-encoding all other bytes).
func percentEncodeURIComponent(s string) string {
	const hexUpper = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isRFC3986Unreserved(c) || c == '!' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexUpper[c>>4])
		b.WriteByte(hexUpper[c&0x0f])
	}
	return b.String()
}

func isRFC3986Unreserved(c byte) bool {
	return (c >= 'A' && c <= 'Z') ||
		(c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '~'
}
