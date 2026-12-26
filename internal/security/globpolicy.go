package security

import (
	"fmt"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"unicode"
)

// Why: Windows and default macOS filesystems are case-insensitive; case-fold glob
// matching and overlap checks on those platforms so casing variants (e.g. "Secrets/**")
// cannot bypass denied_paths rules (e.g. "secrets/**").
var globCaseInsensitive = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// Why: Normalize backslashes in glob patterns only (matching internal/config) so
// Windows-style separators in denied_paths/writable_paths are not treated as
// path.Match escape characters on Unix, while target paths keep literal backslashes
// on Unix so filenames like "docs\evil.go" cannot masquerade as "docs/evil.go".
func normalizeGlobPattern(s string) string {
	return strings.ReplaceAll(filepath.ToSlash(s), "\\", "/")
}

// ValidateRelativeGlob validates a repository-relative glob pattern, rejecting
// empty patterns, absolute paths, parent traversal (..), case-insensitive .git
// segments, control characters, and malformed character classes.
func ValidateRelativeGlob(pattern string) error {
	return ValidateRelativeGlobWithOptions(pattern, false)
}

// ValidateRelativeGlobWithOptions validates a repository-relative glob pattern.
// When allowDotGit is false, any .git metadata segment (case-insensitive or with
// Windows trailing dots/spaces) is rejected.
func ValidateRelativeGlobWithOptions(pattern string, allowDotGit bool) error {
	if strings.TrimSpace(pattern) == "" {
		return fmt.Errorf("glob pattern must not be empty")
	}
	for _, r := range pattern {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("glob pattern contains control character")
		}
	}
	if pattern != strings.TrimSpace(pattern) {
		return fmt.Errorf("glob pattern %q must not have leading or trailing whitespace", pattern)
	}
	if strings.HasPrefix(pattern, "/") || strings.HasPrefix(pattern, "\\") {
		return fmt.Errorf("glob pattern %q must be relative", pattern)
	}
	if len(pattern) >= 2 && isASCIIAlpha(pattern[0]) && pattern[1] == ':' {
		return fmt.Errorf("glob pattern %q must not include drive prefix", pattern)
	}
	if !allowDotGit && HasGitMetadataSegment(pattern) {
		return fmt.Errorf("glob pattern %q must not reference .git metadata", pattern)
	}
	slashed := normalizeGlobPattern(pattern)
	segs := strings.Split(slashed, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("glob pattern %q contains invalid path segment %q", pattern, seg)
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return fmt.Errorf("glob pattern %q contains trailing dot or space in segment %q", pattern, seg)
		}
		if !allowDotGit && strings.EqualFold(strings.TrimRight(seg, ". "), ".git") {
			return fmt.Errorf("glob pattern %q must not reference .git metadata", pattern)
		}
		if seg != "**" {
			if _, ok := parseSegmentGlob(seg); !ok {
				return fmt.Errorf("glob pattern %q has malformed segment %q", pattern, seg)
			}
			if _, err := path.Match(seg, ""); err != nil {
				return fmt.Errorf("glob pattern %q has malformed segment %q: %w", pattern, seg, err)
			}
			if !allowDotGit && seg != "*" {
				if matched, matchErr := path.Match(strings.ToLower(seg), ".git"); matchErr == nil && matched {
					return fmt.Errorf("glob pattern %q must not reference .git metadata", pattern)
				}
			}
		}
	}
	return nil
}

// MatchGlob reports whether relPath matches pattern using slash-normalized
// segments supporting *, ?, character classes, and ** (zero or more segments).
// Returns false on empty or malformed patterns.
func MatchGlob(pattern, relPath string) bool {
	return matchGlobFold(pattern, relPath, globCaseInsensitive)
}

func matchGlobFold(pattern, relPath string, caseInsensitive bool) bool {
	if relPath == "" {
		return false
	}
	if caseInsensitive {
		pattern = strings.ToLower(pattern)
		relPath = strings.ToLower(relPath)
	}
	pSegs, ok := parseGlobSegmentsStrict(pattern)
	if !ok {
		return false
	}
	tSegs := strings.Split(filepath.ToSlash(relPath), "/")
	return matchGlobSegments(pSegs, tSegs)
}

// MatchAnyGlob reports whether relPath matches any pattern in patterns.
func MatchAnyGlob(patterns []string, relPath string) bool {
	if relPath == "" {
		return false
	}
	slashed := filepath.ToSlash(relPath)
	for _, g := range patterns {
		if MatchGlob(g, slashed) {
			return true
		}
	}
	return false
}

// GlobsOverlap reports whether two path glob patterns can match a common path.
// Fails closed (returns true) on empty or malformed patterns so invalid rules
// cannot bypass denied_paths or protected-path checks.
func GlobsOverlap(a, b string) bool {
	return globsOverlapFold(a, b, globCaseInsensitive)
}

func globsOverlapFold(a, b string, caseInsensitive bool) bool {
	if caseInsensitive {
		a = strings.ToLower(a)
		b = strings.ToLower(b)
	}
	aSegs, okA := parseGlobSegmentsStrict(a)
	bSegs, okB := parseGlobSegmentsStrict(b)
	if !okA || !okB {
		//Why: Pre-validate both full patterns before DP so a malformed tail segment
		// (e.g. "other/[unclosed") fails closed even when an earlier segment differs.
		return true
	}
	memo := make(map[[2]int]bool, (len(aSegs)+1)*(len(bSegs)+1))
	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		key := [2]int{i, j}
		if v, ok := memo[key]; ok {
			return v
		}
		var res bool
		switch {
		case i == len(aSegs) && j == len(bSegs):
			res = true
		case i < len(aSegs) && aSegs[i] == "**":
			res = dp(i+1, j) || (j < len(bSegs) && dp(i, j+1))
		case j < len(bSegs) && bSegs[j] == "**":
			res = dp(i, j+1) || (i < len(aSegs) && dp(i+1, j))
		case i == len(aSegs) || j == len(bSegs):
			res = false
		default:
			res = segmentGlobsOverlap(aSegs[i], bSegs[j]) && dp(i+1, j+1)
		}
		memo[key] = res
		return res
	}
	return dp(0, 0)
}

func parseGlobSegmentsStrict(pattern string) ([]string, bool) {
	if strings.TrimSpace(pattern) == "" || pattern != strings.TrimSpace(pattern) {
		return nil, false
	}
	for _, r := range pattern {
		if r < 0x20 || r == 0x7f {
			return nil, false
		}
	}
	if strings.HasPrefix(pattern, "/") || strings.HasPrefix(pattern, "\\") {
		return nil, false
	}
	if len(pattern) >= 2 && isASCIIAlpha(pattern[0]) && pattern[1] == ':' {
		return nil, false
	}
	segs := strings.Split(normalizeGlobPattern(pattern), "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return nil, false
		}
		if strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " ") {
			return nil, false
		}
		if seg != "**" {
			if _, ok := parseSegmentGlob(seg); !ok {
				return nil, false
			}
			if _, err := path.Match(seg, ""); err != nil {
				return nil, false
			}
		}
	}
	return segs, true
}

// OverlapsAnyGlob reports whether pattern overlaps with any candidate glob.
func OverlapsAnyGlob(pattern string, candidates []string) bool {
	for _, candidate := range candidates {
		if GlobsOverlap(pattern, candidate) {
			return true
		}
	}
	return false
}

func matchGlobSegments(pSegs, tSegs []string) bool {
	//Why: Collapse adjacent "**" segments and memoize (pi, ti) states so repeated
	// wildcards in client-supplied writable_paths cannot trigger exponential backtracking.
	collapsed := make([]string, 0, len(pSegs))
	for _, seg := range pSegs {
		if seg == "**" && len(collapsed) > 0 && collapsed[len(collapsed)-1] == "**" {
			continue
		}
		collapsed = append(collapsed, seg)
	}
	pn, tn := len(collapsed), len(tSegs)
	stride := tn + 1
	memo := make([]uint8, (pn+1)*stride) // 0=unvisited, 1=false, 2=true
	var match func(pi, ti int) bool
	match = func(pi, ti int) bool {
		if pi == pn {
			return ti == tn
		}
		idx := pi*stride + ti
		if memo[idx] != 0 {
			return memo[idx] == 2
		}
		ok := false
		if collapsed[pi] == "**" {
			if pi+1 == pn {
				ok = true
			} else {
				ok = match(pi+1, ti) || (ti < tn && match(pi, ti+1))
			}
		} else if ti < tn {
			if m, err := path.Match(collapsed[pi], tSegs[ti]); err == nil && m {
				ok = match(pi+1, ti+1)
			}
		}
		if ok {
			memo[idx] = 2
		} else {
			memo[idx] = 1
		}
		return ok
	}
	return match(0, 0)
}

type segmentAtomKind uint8

const (
	atomLit segmentAtomKind = iota
	atomAny
	atomStar
	atomClass
)

type segmentAtom struct {
	kind   segmentAtomKind
	lit    rune
	negate bool
	ranges [][2]rune
}

func parseSegmentGlob(pattern string) ([]segmentAtom, bool) {
	runes := []rune(pattern)
	atoms := make([]segmentAtom, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if len(atoms) == 0 || atoms[len(atoms)-1].kind != atomStar {
				atoms = append(atoms, segmentAtom{kind: atomStar})
			}
		case '?':
			atoms = append(atoms, segmentAtom{kind: atomAny})
		case '\\':
			if i+1 >= len(runes) {
				return nil, false
			}
			i++
			atoms = append(atoms, segmentAtom{kind: atomLit, lit: runes[i]})
		case '[':
			i++
			neg := false
			if i < len(runes) && runes[i] == '^' {
				neg = true
				i++
			}
			var ranges [][2]rune
			closed := false
			for i < len(runes) {
				if runes[i] == ']' && len(ranges) > 0 {
					closed = true
					break
				}
				lo := runes[i]
				if lo == '\\' && i+1 < len(runes) {
					i++
					lo = runes[i]
				}
				hi := lo
				if i+2 < len(runes) && runes[i+1] == '-' && runes[i+2] != ']' {
					i += 2
					hi = runes[i]
					if hi == '\\' && i+1 < len(runes) {
						i++
						hi = runes[i]
					}
				}
				if lo > hi {
					return nil, false
				}
				ranges = append(ranges, [2]rune{lo, hi})
				i++
			}
			if !closed {
				return nil, false
			}
			atoms = append(atoms, segmentAtom{kind: atomClass, negate: neg, ranges: ranges})
		default:
			atoms = append(atoms, segmentAtom{kind: atomLit, lit: runes[i]})
		}
	}
	return atoms, true
}

func atomsOverlapSingleChar(a, b segmentAtom) bool {
	//Why: Compute exact rune-interval intersections rather than heuristic sampling so
	// negated character classes (e.g. "[^a-bd-f]" vs "[b-d]") are always exact.
	return runeIntervalsOverlap(atomRuneIntervals(a), atomRuneIntervals(b))
}

func atomRuneIntervals(a segmentAtom) [][2]rune {
	nonSlash := [][2]rune{{0, '/' - 1}, {'/' + 1, unicode.MaxRune}}
	switch a.kind {
	case atomAny:
		return nonSlash
	case atomLit:
		if a.lit == '/' {
			return nil
		}
		return [][2]rune{{a.lit, a.lit}}
	case atomClass:
		norm := normalizeRuneIntervals(a.ranges)
		if a.negate {
			return subtractRuneIntervals(nonSlash, norm)
		}
		return subtractRuneIntervals(norm, [][2]rune{{'/', '/'}})
	default:
		return nil
	}
}

func normalizeRuneIntervals(in [][2]rune) [][2]rune {
	if len(in) == 0 {
		return nil
	}
	cp := make([][2]rune, 0, len(in))
	for _, rg := range in {
		lo, hi := rg[0], rg[1]
		if lo < 0 {
			lo = 0
		}
		if hi > unicode.MaxRune {
			hi = unicode.MaxRune
		}
		if lo <= hi {
			cp = append(cp, [2]rune{lo, hi})
		}
	}
	if len(cp) == 0 {
		return nil
	}
	sort.Slice(cp, func(i, j int) bool {
		if cp[i][0] != cp[j][0] {
			return cp[i][0] < cp[j][0]
		}
		return cp[i][1] < cp[j][1]
	})
	out := make([][2]rune, 0, len(cp))
	cur := cp[0]
	for _, rg := range cp[1:] {
		if rg[0] <= cur[1]+1 {
			if rg[1] > cur[1] {
				cur[1] = rg[1]
			}
			continue
		}
		out = append(out, cur)
		cur = rg
	}
	out = append(out, cur)
	return out
}

func subtractRuneIntervals(base, sub [][2]rune) [][2]rune {
	if len(base) == 0 || len(sub) == 0 {
		return base
	}
	out := make([][2]rune, 0, len(base)+len(sub))
	for _, b := range base {
		curLo, curHi := b[0], b[1]
		remaining := true
		for _, s := range sub {
			if s[1] < curLo {
				continue
			}
			if s[0] > curHi {
				break
			}
			if s[0] > curLo {
				out = append(out, [2]rune{curLo, s[0] - 1})
			}
			if s[1] >= curHi {
				remaining = false
				break
			}
			curLo = s[1] + 1
		}
		if remaining && curLo <= curHi {
			out = append(out, [2]rune{curLo, curHi})
		}
	}
	return out
}

func runeIntervalsOverlap(a, b [][2]rune) bool {
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		if a[i][1] < b[j][0] {
			i++
		} else if b[j][1] < a[i][0] {
			j++
		} else {
			return true
		}
	}
	return false
}

func segmentGlobsOverlap(a, b string) bool {
	atomsA, okA := parseSegmentGlob(a)
	atomsB, okB := parseSegmentGlob(b)
	_, errA := path.Match(a, "")
	_, errB := path.Match(b, "")
	if !okA || !okB || errA != nil || errB != nil {
		//Why: Fail closed on malformed glob syntax so invalid patterns cannot bypass overlap checks.
		return true
	}
	n, m := len(atomsA), len(atomsB)
	dp := make([][]bool, n+1)
	for i := range dp {
		dp[i] = make([]bool, m+1)
	}
	dp[n][m] = true
	for i := n; i >= 0; i-- {
		for j := m; j >= 0; j-- {
			if i == n && j == m {
				continue
			}
			switch {
			case i < n && atomsA[i].kind == atomStar:
				dp[i][j] = dp[i+1][j] || (j < m && dp[i][j+1])
			case j < m && atomsB[j].kind == atomStar:
				dp[i][j] = dp[i][j+1] || (i < n && dp[i+1][j])
			case i < n && j < m:
				dp[i][j] = atomsOverlapSingleChar(atomsA[i], atomsB[j]) && dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
