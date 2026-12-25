package redact

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"sync"
)

// Placeholder replaces scrubbed secret occurrences.
const Placeholder = "[REDACTED]"

var placeholderBytes = []byte(Placeholder)

// Redactor scrubs registered secret values across raw, URL-encoded, Base64,
// and JSON-escaped representations. It is safe for concurrent use.
type Redactor struct {
	mu       sync.RWMutex
	variants []string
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
	//Why: Copy-on-write publishes an immutable snapshot slice so concurrent Scrub*
	// readers never race with AddValues sorting or appending to the backing array.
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
		r.variants = next
	}
}

func expandVariants(secret string) []string {
	out := []string{
		secret,
		url.QueryEscape(secret),
		url.PathEscape(secret),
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

// ScrubString replaces all registered secret variants in s with Placeholder.
func (r *Redactor) ScrubString(s string) string {
	if r == nil || s == "" {
		return s
	}
	r.mu.RLock()
	variants := r.variants
	r.mu.RUnlock()
	if len(variants) == 0 {
		return s
	}
	for _, v := range variants {
		if strings.Contains(s, v) {
			s = strings.ReplaceAll(s, v, Placeholder)
		}
	}
	return s
}

// ScrubBytes replaces all registered secret variants in b with Placeholder.
func (r *Redactor) ScrubBytes(b []byte) []byte {
	if r == nil || len(b) == 0 {
		return b
	}
	r.mu.RLock()
	variants := r.variants
	r.mu.RUnlock()
	if len(variants) == 0 {
		return b
	}
	out := b
	for _, v := range variants {
		vb := []byte(v)
		if bytes.Contains(out, vb) {
			out = bytes.ReplaceAll(out, vb, placeholderBytes)
		}
	}
	return out
}
