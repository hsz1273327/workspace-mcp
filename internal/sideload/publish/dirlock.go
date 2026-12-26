package publish

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

// trackedDir records non-exclusive reference counts for a directory newly
// created by Stage under a canonical destination root. A tracked directory is
// pruned only when both activeRefs (in-flight staged items) and pubRefs
// (published batches holding artifacts beneath it) drop to zero.
type trackedDir struct {
	dir        safefs.CreatedDir
	activeRefs int
	pubRefs    int
}

// rootDirState serializes directory creation, publish promotion, and empty-dir
// pruning for a single canonical destination root so concurrent Stage,
// PublishStaged, Cleanup, and rollback calls never unlink an in-use directory,
// never report false ENOTEMPTY residuals, and never leak empty directories
// regardless of rollback order.
type rootDirState struct {
	mu      sync.Mutex
	refs    int
	tracked map[string]*trackedDir
}

var (
	rootStatesMu sync.Mutex
	rootStates   = make(map[string]*rootDirState)
)

// lockRootDir acquires the per-canonicalRoot directory-lifecycle lock and
// returns the locked state plus a release callback that garbage-collects idle
// entries once no goroutine or tracked directories remain.
func lockRootDir(canonicalRoot string) (*rootDirState, func()) {
	rootStatesMu.Lock()
	st := rootStates[canonicalRoot]
	if st == nil {
		st = &rootDirState{
			tracked: make(map[string]*trackedDir),
		}
		rootStates[canonicalRoot] = st
	}
	st.refs++
	rootStatesMu.Unlock()

	st.mu.Lock()
	return st, func() {
		st.mu.Unlock()
		rootStatesMu.Lock()
		st.refs--
		if st.refs == 0 {
			//Why: Re-acquire st.mu under rootStatesMu (consistent lock order
			// rootStatesMu -> st.mu, while refs == 0 blocks new acquisitions)
			// so emptiness is verified atomically with map deletion.
			st.mu.Lock()
			empty := len(st.tracked) == 0
			st.mu.Unlock()
			if empty && rootStates[canonicalRoot] == st {
				delete(rootStates, canonicalRoot)
			}
		}
		rootStatesMu.Unlock()
	}
}

// dirAncestors returns parentRel and all non-empty slash-normalized ancestors
// (deepest-first), e.g. "a/b/c" -> ["a/b/c", "a/b", "a"].
func dirAncestors(parentRel string) []string {
	clean := filepath.ToSlash(filepath.Clean(parentRel))
	if clean == "" || clean == "." {
		return nil
	}
	var out []string
	for cur := clean; cur != "" && cur != "."; {
		out = append(out, cur)
		next := filepath.ToSlash(filepath.Dir(cur))
		if next == cur {
			break
		}
		cur = next
	}
	return out
}

func (s *rootDirState) recordCreated(created []safefs.CreatedDir) {
	for _, d := range created {
		if d.Rel == "" || d.Rel == "." || d.Info == nil {
			continue
		}
		if existing, exists := s.tracked[d.Rel]; !exists {
			s.tracked[d.Rel] = &trackedDir{dir: d}
		} else if !os.SameFile(existing.dir.Info, d.Info) {
			//Why: Refresh metadata if a root or directory was recreated with a
			// new inode so subsequent pruning verifies against the live directory.
			existing.dir = d
		}
	}
}

func (s *rootDirState) pinDir(parentRel string) {
	for _, anc := range dirAncestors(parentRel) {
		if td, ok := s.tracked[anc]; ok {
			td.activeRefs++
		}
	}
}

// promotePublishedDirs decrements activeRefs for each staged item in a
// published batch and increments pubRefs once per unique tracked ancestor,
// returning the tracked ancestor paths whose pubRef belongs to this batch's
// rollback closure.
func (s *rootDirState) promotePublishedDirs(parentRels []string) []string {
	uniqueTracked := make(map[string]struct{})
	for _, rel := range parentRels {
		for _, anc := range dirAncestors(rel) {
			if td, ok := s.tracked[anc]; ok {
				if td.activeRefs > 0 {
					td.activeRefs--
				}
				uniqueTracked[anc] = struct{}{}
			}
		}
	}
	//Why: Non-exclusive pubRefs let multiple batches publish under the same
	// newly created ancestor and later roll back in any order without false
	// ENOTEMPTY errors or leaked empty directories.
	promoted := make([]string, 0, len(uniqueTracked))
	for anc := range uniqueTracked {
		s.tracked[anc].pubRefs++
		promoted = append(promoted, anc)
	}
	return promoted
}

// releaseStagedDirs decrements activeRefs for a failed/aborted batch and pops
// any tracked directories whose activeRefs and pubRefs are both zero.
func (s *rootDirState) releaseStagedDirs(parentRels []string, createdDirs []safefs.CreatedDir) []safefs.CreatedDir {
	candidates := make(map[string]struct{}, len(createdDirs))
	for _, rel := range parentRels {
		for _, anc := range dirAncestors(rel) {
			if td, ok := s.tracked[anc]; ok {
				if td.activeRefs > 0 {
					td.activeRefs--
				}
				candidates[anc] = struct{}{}
			}
		}
	}
	for _, d := range createdDirs {
		if d.Rel != "" && d.Rel != "." {
			candidates[d.Rel] = struct{}{}
		}
	}
	return s.popIdleTracked(candidates)
}

// releasePublishedDirs decrements pubRefs for a rolling-back published batch
// and pops any tracked directories whose activeRefs and pubRefs are both zero.
func (s *rootDirState) releasePublishedDirs(promotedRels []string) []safefs.CreatedDir {
	candidates := make(map[string]struct{}, len(promotedRels))
	for _, rel := range promotedRels {
		if td, ok := s.tracked[rel]; ok {
			if td.pubRefs > 0 {
				td.pubRefs--
			}
			candidates[rel] = struct{}{}
		}
	}
	return s.popIdleTracked(candidates)
}

func (s *rootDirState) popIdleTracked(candidates map[string]struct{}) []safefs.CreatedDir {
	var toPrune []safefs.CreatedDir
	for rel := range candidates {
		td, ok := s.tracked[rel]
		if !ok || td.activeRefs > 0 || td.pubRefs > 0 {
			continue
		}
		delete(s.tracked, rel)
		toPrune = append(toPrune, td.dir)
	}
	return toPrune
}
