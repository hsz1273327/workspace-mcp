package publish

import (
	"path/filepath"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

// rootDirState serializes directory creation and empty-directory pruning for a
// single canonical destination root so concurrent Stage/Cleanup calls never
// unlink a directory that another in-flight batch just pinned, and never report
// false residual errors on shared directories.
type rootDirState struct {
	mu           sync.Mutex
	refs         int
	activeDirs   map[string]int
	deferredDirs map[string]safefs.CreatedDir
}

var (
	rootStatesMu sync.Mutex
	rootStates   = make(map[string]*rootDirState)
)

// lockRootDir acquires the per-canonicalRoot directory-lifecycle lock and
// returns the locked state plus a release callback that garbage-collects idle
// entries once no goroutine or active/deferred directory references remain.
func lockRootDir(canonicalRoot string) (*rootDirState, func()) {
	rootStatesMu.Lock()
	st := rootStates[canonicalRoot]
	if st == nil {
		st = &rootDirState{
			activeDirs:   make(map[string]int),
			deferredDirs: make(map[string]safefs.CreatedDir),
		}
		rootStates[canonicalRoot] = st
	}
	st.refs++
	rootStatesMu.Unlock()

	st.mu.Lock()
	return st, func() {
		//Why: Compute emptiness while holding st.mu, then check st.refs == 0 under
		// rootStatesMu so idle map entries are reclaimed without data races.
		empty := len(st.activeDirs) == 0 && len(st.deferredDirs) == 0
		st.mu.Unlock()
		rootStatesMu.Lock()
		st.refs--
		if st.refs == 0 && empty {
			delete(rootStates, canonicalRoot)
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

func (s *rootDirState) pinDir(parentRel string) {
	for _, anc := range dirAncestors(parentRel) {
		s.activeDirs[anc]++
	}
}

// releasePublishedDirs decrements activeDir pins for a successfully published
// batch and transfers any deferred empty-dir records on those ancestors to the
// caller so a subsequent post-publish rollback still prunes shared dirs.
func (s *rootDirState) releasePublishedDirs(parentRels []string) []safefs.CreatedDir {
	var adopted []safefs.CreatedDir
	for _, rel := range parentRels {
		for _, anc := range dirAncestors(rel) {
			if n := s.activeDirs[anc]; n <= 1 {
				delete(s.activeDirs, anc)
			} else {
				s.activeDirs[anc] = n - 1
			}
			//Why: Transfer ownership of any deferred ancestor dir to the publishing
			// batch's rollback closure rather than discarding it, so rolling back
			// the published batch does not leak empty dirs created by an earlier
			// failed batch.
			if d, ok := s.deferredDirs[anc]; ok {
				delete(s.deferredDirs, anc)
				adopted = append(adopted, d)
			}
		}
	}
	return adopted
}

// releaseAndSelectPruneDirs decrements activeDir pins for a failed/aborted
// batch and returns the subset of createdDirs (plus any previously deferred
// directories whose last active user just exited) that are now safe to prune.
func (s *rootDirState) releaseAndSelectPruneDirs(parentRels []string, createdDirs []safefs.CreatedDir) []safefs.CreatedDir {
	releasedZero := make(map[string]struct{})
	for _, rel := range parentRels {
		for _, anc := range dirAncestors(rel) {
			if n := s.activeDirs[anc]; n <= 1 {
				delete(s.activeDirs, anc)
				releasedZero[anc] = struct{}{}
			} else {
				s.activeDirs[anc] = n - 1
			}
		}
	}

	seen := make(map[string]struct{}, len(createdDirs)+len(releasedZero))
	var toPrune []safefs.CreatedDir
	consider := func(d safefs.CreatedDir) {
		if d.Rel == "" || d.Rel == "." || d.Info == nil {
			return
		}
		if _, dup := seen[d.Rel]; dup {
			return
		}
		seen[d.Rel] = struct{}{}
		if s.activeDirs[d.Rel] > 0 {
			//Why: Another concurrent batch is actively staging inside this
			// directory; defer pruning to the last active batch instead of
			// unlinking beneath it or reporting a false ENOTEMPTY residual error.
			if _, exists := s.deferredDirs[d.Rel]; !exists {
				s.deferredDirs[d.Rel] = d
			}
			return
		}
		delete(s.deferredDirs, d.Rel)
		toPrune = append(toPrune, d)
	}
	for _, d := range createdDirs {
		consider(d)
	}
	for rel := range releasedZero {
		if d, ok := s.deferredDirs[rel]; ok {
			consider(d)
		}
	}
	return toPrune
}
