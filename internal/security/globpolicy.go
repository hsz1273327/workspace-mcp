package security

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

// ValidateRelativeGlob validates a repository-relative glob pattern, rejecting
// empty patterns, absolute paths, parent traversal (..), case-insensitive .git
// segments, control characters, and malformed character classes.
func ValidateRelativeGlob(pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return fmt.Errorf("glob pattern must not be empty")
	}
	for _, r := range pattern {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("glob pattern contains control character")
		}
	}
	if strings.HasPrefix(pattern, "/") || strings.HasPrefix(pattern, "\\") {
		return fmt.Errorf("glob pattern %q must be relative", pattern)
	}
	if len(pattern) >= 2 && isASCIIAlpha(pattern[0]) && pattern[1] == ':' {
		return fmt.Errorf("glob pattern %q must not include drive prefix", pattern)
	}
	if HasGitMetadataSegment(pattern) {
		return fmt.Errorf("glob pattern %q must not reference .git metadata", pattern)
	}
	slashed := filepath.ToSlash(pattern)
	segs := strings.Split(slashed, "/")
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("glob pattern %q contains invalid path segment %q", pattern, seg)
		}
		if strings.EqualFold(seg, ".git") {
			return fmt.Errorf("glob pattern %q must not reference .git metadata", pattern)
		}
		if seg != "**" {
			if _, ok := parseSegmentGlob(seg); !ok {
				return fmt.Errorf("glob pattern %q has malformed segment %q", pattern, seg)
			}
		}
	}
	return nil
}

// MatchGlob reports whether relPath matches pattern using slash-normalized
// segments supporting *, ?, character classes, and ** (zero or more segments).
// Returns false on empty or malformed patterns.
func MatchGlob(pattern, relPath string) bool {
	if pattern == "" || relPath == "" {
		return false
	}
	for _, r := range pattern {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	pSegs := strings.Split(filepath.ToSlash(pattern), "/")
	for _, seg := range pSegs {
		if seg != "**" {
			if _, ok := parseSegmentGlob(seg); !ok {
				return false
			}
		}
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
		if MatchGlob(strings.TrimSpace(g), slashed) {
			return true
		}
	}
	return false
}

// GlobsOverlap reports whether two path glob patterns can match a common path.
// Fails closed (returns true) on empty or malformed patterns so invalid rules
// cannot bypass denied_paths or protected-path checks.
func GlobsOverlap(a, b string) bool {
	if a == "" || b == "" {
		return true
	}
	aSegs := strings.Split(filepath.ToSlash(a), "/")
	bSegs := strings.Split(filepath.ToSlash(b), "/")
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
	for len(pSegs) > 0 {
		if pSegs[0] == "**" {
			for len(pSegs) > 1 && pSegs[1] == "**" {
				pSegs = pSegs[1:]
			}
			if len(pSegs) == 1 {
				return true
			}
			for i := 0; i <= len(tSegs); i++ {
				if matchGlobSegments(pSegs[1:], tSegs[i:]) {
					return true
				}
			}
			return false
		}
		if len(tSegs) == 0 {
			return false
		}
		ok, err := path.Match(pSegs[0], tSegs[0])
		if err != nil || !ok {
			return false
		}
		pSegs = pSegs[1:]
		tSegs = tSegs[1:]
	}
	return len(tSegs) == 0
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

func (a segmentAtom) matchesRune(r rune) bool {
	switch a.kind {
	case atomAny:
		return r != '/'
	case atomLit:
		return r == a.lit
	case atomClass:
		if r == '/' {
			return false
		}
		inRange := false
		for _, rg := range a.ranges {
			if r >= rg[0] && r <= rg[1] {
				inRange = true
				break
			}
		}
		if a.negate {
			return !inRange
		}
		return inRange
	default:
		return false
	}
}

func atomsOverlapSingleChar(a, b segmentAtom) bool {
	if a.kind == atomAny || b.kind == atomAny {
		return true
	}
	if a.kind == atomLit {
		return b.matchesRune(a.lit)
	}
	if b.kind == atomLit {
		return a.matchesRune(b.lit)
	}
	candidates := make([]rune, 0, len(a.ranges)*2+len(b.ranges)*2+5)
	for _, rg := range a.ranges {
		candidates = append(candidates, rg[0], rg[1])
	}
	for _, rg := range b.ranges {
		candidates = append(candidates, rg[0], rg[1])
	}
	candidates = append(candidates, 'a', 'A', '0', '_', '\u0100')
	for _, c := range candidates {
		if a.matchesRune(c) && b.matchesRune(c) {
			return true
		}
	}
	return a.negate && b.negate
}

func segmentGlobsOverlap(a, b string) bool {
	atomsA, okA := parseSegmentGlob(a)
	atomsB, okB := parseSegmentGlob(b)
	if !okA || !okB {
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
