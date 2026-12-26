package publish

import (
	"path/filepath"
	"sync"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

// rootDirState serializes directory creation, publish ownership transfer, and
// empty-directory pruning for a single canonical destination root so concurrent
// Stage/PublishStaged/Cleanup/rollback calls never unlink a directory pinned by
// another batch or report false ENOTEMPTY residuals on directories claimed by a
// concurrent publish.
type rootDirState struct {
	mu             sync.Mutex
	refs           int
	activeDirs     map[string]int
	pendingCreated map[string]safefs.CreatedDir
}

var (
	rootStatesMu sync.Mutex
	rootStates   = make(map[string]*rootDirState)
)

// lockRootDir acquires the per-canonicalRoot directory-lifecycle lock and
// returns the locked state plus a release callback that garbage-collects idle
// entries once no goroutine or active/pending directory references remain.
func lockRootDir(canonicalRoot string) (*rootDirState, func()) {
	rootStatesMu.Lock()
	st := rootStates[canonicalRoot]
	if st == nil {
		st = &rootDirState{
			activeDirs:     make(map[string]int),
			pendingCreated: make(map[string]safefs.CreatedDir),
		}
		rootStates[canonicalRoot] = st
	}
	st.refs++
	rootStatesMu.Unlock()

	st.mu.Lock()
	return st, func() {
		//Why: Compute emptiness while holding st.mu, then check st.refs == 0 under
		// rootStatesMu so idle map entries are reclaimed without data races.
		empty := len(st.activeDirs) == 0 && len(st.pendingCreated) == 0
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

func (s *rootDirState) recordCreated(created []safefs.CreatedDir) {
	for _, d := range created {
		if d.Rel == "" || d.Rel == "." || d.Info == nil {
			continue
		}
		if _, exists := s.pendingCreated[d.Rel]; !exists {
			s.pendingCreated[d.Rel] = d
		}
	}
}

func (s *rootDirState) pinDir(parentRel string) {
	for _, anc := range dirAncestors(parentRel) {
		s.activeDirs[anc]++
	}
}

// claimPublishedDirs decrements activeDir pins for a successfully published
// batch and transfers ownership of any newly created ancestor directories from
// pendingCreated into the caller's rollback closure.
func (s *rootDirState) claimPublishedDirs(parentRels []string) []safefs.CreatedDir {
	var claimed []safefs.CreatedDir
	for _, rel := range parentRels {
		for _, anc := range dirAncestors(rel) {
			if n := s.activeDirs[anc]; n <= 1 {
				delete(s.activeDirs, anc)
			} else {
				s.activeDirs[anc] = n - 1
			}
			//Why: Removing anc from pendingCreated ensures any concurrent batch
			// that originally created anc and later fails will not try to rmdir
			// it and hit ENOTEMPTY, while transferring ownership to this batch's
			// rollback closure so a subsequent rollback still prunes empty dirs.
			if d, ok := s.pendingCreated[anc]; ok {
				delete(s.pendingCreated, anc)
				claimed = append(claimed, d)
			}
		}
	}
	return claimed
}

// releaseAndSelectPruneDirs decrements activeDir pins for a failed/aborted
// batch and pops any still-unclaimed newly created directories whose active
// count has reached zero.
func (s *rootDirState) releaseAndSelectPruneDirs(parentRels []string, createdDirs []safefs.CreatedDir) []safefs.CreatedDir {
	candidates := make(map[string]struct{}, len(createdDirs))
	for _, rel := range parentRels {
		for _, anc := range dirAncestors(rel) {
			if n := s.activeDirs[anc]; n <= 1 {
				delete(s.activeDirs, anc)
				candidates[anc] = struct{}{}
			} else {
				s.activeDirs[anc] = n - 1
			}
		}
	}
	for _, d := range createdDirs {
		if d.Rel != "" && d.Rel != "." {
			candidates[d.Rel] = struct{}{}
		}
	}

	var toPrune []safefs.CreatedDir
	for rel := range candidates {
		if s.activeDirs[rel] > 0 {
			continue
		}
		//Why: Only prune directories still present in pendingCreated; dirs
		// already claimed by a concurrent PublishStaged now hold published
		// artifacts and are owned by that publish's rollback closure.
		if d, ok := s.pendingCreated[rel]; ok {
			delete(s.pendingCreated, rel)
			toPrune = append(toPrune, d)
		}
	}
	return toPrune
}

// selectRollbackPruneDirs evaluates directories owned by a published batch's
// rollback closure: any directory currently pinned by another in-flight Stage
// batch is handed back to pendingCreated, while idle ones are pruned now.
func (s *rootDirState) selectRollbackPruneDirs(claimed []safefs.CreatedDir) []safefs.CreatedDir {
	seen := make(map[string]struct{}, len(claimed))
	var toPrune []safefs.CreatedDir
	for _, d := range claimed {
		if d.Rel == "" || d.Rel == "." || d.Info == nil {
			continue
		}
		if _, dup := seen[d.Rel]; dup {
			continue
		}
		seen[d.Rel] = struct{}{}
		if s.activeDirs[d.Rel] > 0 {
			if _, exists := s.pendingCreated[d.Rel]; !exists {
				s.pendingCreated[d.Rel] = d
			}
			continue
		}
		delete(s.pendingCreated, d.Rel)
		toPrune = append(toPrune, d)
	}
	return toPrune
}
