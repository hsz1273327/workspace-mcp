package redact

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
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
	marker   string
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

// ScrubString replaces all registered secret variants in s in a single pass,
// plus a bounded JSON-escape decode-and-span-replace pass when backslashes exist.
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
	//Why: Collect overlapping/self-overlapping match spans across raw text,
	// JSON escapes, and case-insensitive multi-layer percent encodings so
	// partial/overlapping matches never leave trailing secret fragments.
	out := scrubRawSpans(s, variants, marker)
	if strings.ContainsRune(out, '\\') {
		out = scrubJSONEscapedSpans(out, variants, marker)
	}
	if strings.ContainsRune(out, '%') {
		out = scrubPercentEncodedSpans(out, variants, marker)
	}
	return out
}

type redactSpan struct{ start, end int }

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
	for _, h := range hits {
		if len(merged) == 0 || h.start > merged[len(merged)-1].end {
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

func scrubPercentEncodedSpans(s string, variants []string, marker string) string {
	var hits []redactSpan
	cur := s
	curStart := make([]int, len(s))
	curEnd := make([]int, len(s))
	for i := 0; i < len(s); i++ {
		curStart[i] = i
		curEnd[i] = i + 1
	}
	for depth := 0; depth < maxJSONEscapeDecodeDepth; depth++ {
		if !strings.ContainsRune(cur, '%') {
			break
		}
		decoded, stepStart, stepEnd, changed := decodePercentWithSpans(cur)
		if !changed || len(decoded) == 0 {
			break
		}
		nextStart := make([]int, len(decoded))
		nextEnd := make([]int, len(decoded))
		for k := range decoded {
			nextStart[k] = curStart[stepStart[k]]
			nextEnd[k] = curEnd[stepEnd[k]-1]
		}
		decodedStr := string(decoded)
		for pos := 0; pos < len(decodedStr); pos++ {
			for _, v := range variants {
				if v != "" && len(v) <= len(decodedStr)-pos && strings.HasPrefix(decodedStr[pos:], v) {
					start := nextStart[pos]
					end := nextEnd[pos+len(v)-1]
					if start >= 0 && end > start && end <= len(s) {
						hits = append(hits, redactSpan{start: start, end: end})
					}
					break
				}
			}
		}
		cur = decodedStr
		curStart = nextStart
		curEnd = nextEnd
	}
	return applyMergedSpans(s, hits, marker)
}

func decodePercentWithSpans(s string) ([]byte, []int, []int, bool) {
	decoded := make([]byte, 0, len(s))
	origStart := make([]int, 0, len(s))
	origEnd := make([]int, 0, len(s))
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexNib(s[i+1])
			lo, ok2 := hexNib(s[i+2])
			if ok1 && ok2 {
				decoded = append(decoded, hi<<4|lo)
				origStart = append(origStart, i)
				origEnd = append(origEnd, i+3)
				i += 3
				changed = true
				continue
			}
		}
		decoded = append(decoded, s[i])
		origStart = append(origStart, i)
		origEnd = append(origEnd, i+1)
		i++
	}
	return decoded, origStart, origEnd, changed
}

func hexNib(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// ScrubBytes replaces all registered secret variants in b in a single pass,
// including JSON-escaped forms (\uXXXX, surrogate pairs, \/).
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

// scrubJSONEscapedSpans decodes JSON string escapes (\uXXXX including UTF-16
// surrogate pairs, \/, \", \\, \b/\f/\n/\r/\t) while tracking each decoded
// byte's original [start, end) span in s, matches registered variants against
// the decoded view, and replaces only the corresponding original spans in s.
// Why: Upstreams and loggers using Python ensure_ascii=True, JS \uXXXX, or
// escaped slashes (\/) produce combinatorial JSON escapes that static
// json.Marshal variants cannot enumerate.
// maxJSONEscapeDecodeDepth matches security.MaxJSONEscapeDecodeDepth so
// multi-layer JSON-serialized logs/responses (e.g. \\u0073k) are scrubbed.
const maxJSONEscapeDecodeDepth = 4

func scrubJSONEscapedSpans(s string, variants []string, marker string) string {
	var hits []redactSpan

	cur := s
	curStart := make([]int, len(s))
	curEnd := make([]int, len(s))
	//Why: Iterate by byte index (not range s, which yields only rune starts)
	// so every UTF-8 continuation byte has valid [i, i+1) coordinates.
	for i := 0; i < len(s); i++ {
		curStart[i] = i
		curEnd[i] = i + 1
	}

	for depth := 0; depth < maxJSONEscapeDecodeDepth; depth++ {
		if !strings.ContainsRune(cur, '\\') {
			break
		}
		decoded, stepStart, stepEnd, changed := decodeJSONEscapesWithSpans(cur)
		if !changed || len(decoded) == 0 {
			break
		}
		nextStart := make([]int, len(decoded))
		nextEnd := make([]int, len(decoded))
		for k := range decoded {
			nextStart[k] = curStart[stepStart[k]]
			nextEnd[k] = curEnd[stepEnd[k]-1]
		}
		decodedStr := string(decoded)
		for pos := 0; pos < len(decodedStr); pos++ {
			for _, v := range variants {
				if v != "" && len(v) <= len(decodedStr)-pos && strings.HasPrefix(decodedStr[pos:], v) {
					start := nextStart[pos]
					end := nextEnd[pos+len(v)-1]
					if start >= 0 && end > start && end <= len(s) {
						hits = append(hits, redactSpan{start: start, end: end})
					}
					break
				}
			}
		}
		cur = decodedStr
		curStart = nextStart
		curEnd = nextEnd
	}
	return applyMergedSpans(s, hits, marker)
}

func decodeJSONEscapesWithSpans(s string) ([]byte, []int, []int, bool) {
	decoded := make([]byte, 0, len(s))
	origStart := make([]int, 0, len(s))
	origEnd := make([]int, 0, len(s))
	changed := false
	var rbuf [utf8.UTFMax]byte

	appendSpan := func(p []byte, start, end int) {
		for _, bt := range p {
			decoded = append(decoded, bt)
			origStart = append(origStart, start)
			origEnd = append(origEnd, end)
		}
	}

	for i := 0; i < len(s); {
		if s[i] == '\\' && i+1 < len(s) {
			switch s[i+1] {
			case '/', '"', '\\':
				appendSpan([]byte{s[i+1]}, i, i+2)
				i += 2
				changed = true
				continue
			case 'b':
				appendSpan([]byte{'\b'}, i, i+2)
				i += 2
				changed = true
				continue
			case 'f':
				appendSpan([]byte{'\f'}, i, i+2)
				i += 2
				changed = true
				continue
			case 'n':
				appendSpan([]byte{'\n'}, i, i+2)
				i += 2
				changed = true
				continue
			case 'r':
				appendSpan([]byte{'\r'}, i, i+2)
				i += 2
				changed = true
				continue
			case 't':
				appendSpan([]byte{'\t'}, i, i+2)
				i += 2
				changed = true
				continue
			case 'u':
				if u1, ok := parseHex4(s, i+2); ok {
					end := i + 6
					r := rune(u1)
					if utf16.IsSurrogate(r) && u1 >= 0xD800 && u1 <= 0xDBFF && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
						if u2, ok2 := parseHex4(s, i+8); ok2 && u2 >= 0xDC00 && u2 <= 0xDFFF {
							r = utf16.DecodeRune(rune(u1), rune(u2))
							end = i + 12
						}
					}
					n := utf8.EncodeRune(rbuf[:], r)
					appendSpan(rbuf[:n], i, end)
					i = end
					changed = true
					continue
				}
			}
		}
		appendSpan([]byte{s[i]}, i, i+1)
		i++
	}
	return decoded, origStart, origEnd, changed
}

func parseHex4(s string, start int) (uint16, bool) {
	if start+4 > len(s) {
		return 0, false
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := s[start+i]
		var nib uint16
		switch {
		case c >= '0' && c <= '9':
			nib = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nib = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nib = uint16(c-'A') + 10
		default:
			return 0, false
		}
		val = (val << 4) | nib
	}
	return val, true
}
