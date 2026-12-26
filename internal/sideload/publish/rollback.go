package publish

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

type pubCleanupToken struct {
	canonical string
	promoted  []string
	dropped   *atomic.Bool
}

// publishHandle synchronizes Commit and rollback for a published StagedBatch
// so concurrent or repeated calls never double-decrement pubRefs or race.
type publishHandle struct {
	mu         sync.Mutex
	canonical  string
	rootInfo   os.FileInfo
	records    []publishedRecord
	promoted   []string
	dropped    *atomic.Bool
	committed  bool
	rolledBack bool
}

func newPublishHandle(canonical string, rootInfo os.FileInfo, records []publishedRecord, promoted []string) *publishHandle {
	dropped := &atomic.Bool{}
	h := &publishHandle{
		canonical: canonical,
		rootInfo:  rootInfo,
		records:   records,
		promoted:  promoted,
		dropped:   dropped,
	}
	if len(promoted) > 0 {
		//Why: Backstop callers that drop the rollback closure after a committed
		// publish without calling batch.Commit() so pubRefs cannot leak forever.
		runtime.AddCleanup(h, func(tok pubCleanupToken) {
			if tok.dropped.CompareAndSwap(false, true) {
				untrackCommittedDirsOnly(tok.canonical, tok.promoted)
			}
		}, pubCleanupToken{canonical: canonical, promoted: promoted, dropped: dropped})
	}
	return h
}

func (h *publishHandle) commit() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.committed || h.rolledBack {
		return
	}
	//Why: Mark committed under h.mu so a subsequent or concurrent rollback()
	// becomes a safe no-op and never deletes committed artifacts.
	h.committed = true
	if h.dropped.CompareAndSwap(false, true) {
		//Why: Committed artifacts remain on disk permanently; remove their
		// ancestors from s.tracked so sibling Cleanup/rollback never rmdirs them.
		untrackCommittedDirsOnly(h.canonical, h.promoted)
	} else {
		dropIdleTrackedOnly(h.canonical, h.promoted)
	}
}

func (h *publishHandle) rollback() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.committed || h.rolledBack {
		return nil
	}
	err := rollbackPublishedRecords(h.canonical, h.rootInfo, h.records, h.promoted, h.dropped)
	if err == nil {
		//Why: Only mark rolledBack after a clean rollback so failed attempts
		// remain observable and retryable, while h.dropped (atomic.Bool)
		// guarantees pubRefs are released at most once across all calls.
		h.rolledBack = true
	}
	return err
}

func removeMoved(moved []movedItem) error {
	var residual []string
	var firstErr error
	for i := len(moved) - 1; i >= 0; i-- {
		curInfo, statErr := moved[i].dirRoot.Lstat(moved[i].finalName)
		if statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) {
				residual = append(residual, moved[i].relPath)
				if firstErr == nil {
					firstErr = statErr
				}
			}
			continue
		}
		//Why: Publish and rollback are serialized under task.Manager.WithPublishGate;
		// POSIX has no atomic unlink-by-inode syscall, so Lstat+SameFile before
		// dirRoot.Remove is best-effort defense-in-depth against external replacement.
		if moved[i].fileInfo == nil || !os.SameFile(moved[i].fileInfo, curInfo) {
			residual = append(residual, moved[i].relPath)
			if firstErr == nil {
				firstErr = fmt.Errorf("published file %q inode changed before rollback", moved[i].relPath)
			}
			continue
		}
		if err := moved[i].dirRoot.Remove(moved[i].finalName); err != nil && !errors.Is(err, os.ErrNotExist) {
			residual = append(residual, moved[i].relPath)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if firstErr != nil {
		return fmt.Errorf("residual paths %v: %w", residual, firstErr)
	}
	return nil
}

func rollbackPublishedRecords(canonicalRoot string, expectedRootInfo os.FileInfo, records []publishedRecord, promotedDirs []string, pubDropped *atomic.Bool) error {
	allRels := make([]string, len(records))
	for i, rec := range records {
		allRels[i] = rec.relPath
	}
	//Why: OpenPinnedDir rejects symlinks in canonicalRoot, and verifying os.SameFile
	// against the staged root inode rejects a post-publish real-directory swap as well.
	baseRoot, _, err := safefs.OpenPinnedDir(canonicalRoot, "")
	if err != nil {
		if pubDropped == nil || pubDropped.CompareAndSwap(false, true) {
			releasePromotedRefsOnly(canonicalRoot, promotedDirs)
		}
		return fmt.Errorf("residual paths %v: %w", allRels, err)
	}
	defer func() { _ = baseRoot.Close() }()

	openedInfo, statErr := baseRoot.Stat(".")
	if statErr != nil || expectedRootInfo == nil || !os.SameFile(expectedRootInfo, openedInfo) {
		//Why: Release in-memory pubRefs without touching the mismatched
		// filesystem so rootStates does not leak or poison a recreated root.
		if pubDropped == nil || pubDropped.CompareAndSwap(false, true) {
			releasePromotedRefsOnly(canonicalRoot, promotedDirs)
		}
		if statErr != nil {
			return fmt.Errorf("residual paths %v: stat destination root: %w", allRels, statErr)
		}
		return fmt.Errorf("residual paths %v: destination root inode changed since publish", allRels)
	}

	var residual []string
	var firstErr error
	recordErr := func(rel string, e error) {
		residual = append(residual, rel)
		if firstErr == nil {
			firstErr = e
		}
	}
	for i := len(records) - 1; i >= 0; i-- {
		rec := records[i]
		segs, segErr := safefs.ParseSafeRelSegments(rec.relPath, true)
		if segErr != nil {
			recordErr(rec.relPath, segErr)
			continue
		}
		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		dirRoot, openErr := safefs.OpenPinnedSubdirNoCreate(baseRoot, parentRel)
		if openErr != nil {
			//Why: A missing parent directory may have been renamed away after publish,
			// leaving the artifact intact at the moved path; treat as unverified residual.
			recordErr(rec.relPath, openErr)
			continue
		}
		parentOpened, pErr := dirRoot.Stat(".")
		if pErr != nil || rec.parentInfo == nil || !os.SameFile(rec.parentInfo, parentOpened) {
			_ = dirRoot.Close()
			recordErr(rec.relPath, fmt.Errorf("parent directory inode changed since publish"))
			continue
		}
		finalName := segs[len(segs)-1]
		curFileInfo, fErr := dirRoot.Lstat(finalName)
		if fErr != nil {
			_ = dirRoot.Close()
			if !errors.Is(fErr, os.ErrNotExist) {
				recordErr(rec.relPath, fErr)
			}
			continue
		}
		if rec.fileInfo == nil || !os.SameFile(rec.fileInfo, curFileInfo) {
			_ = dirRoot.Close()
			recordErr(rec.relPath, fmt.Errorf("published file inode changed since publish"))
			continue
		}
		remErr := dirRoot.Remove(finalName)
		_ = dirRoot.Close()
		if remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			recordErr(rec.relPath, remErr)
		}
	}
	st, unlock := lockRootDir(canonicalRoot)
	if pubDropped == nil || pubDropped.CompareAndSwap(false, true) {
		_ = st.decrementPublishedRefs(promotedDirs)
	}
	candidates := make(map[string]struct{}, len(promotedDirs))
	for _, rel := range promotedDirs {
		candidates[rel] = struct{}{}
	}
	dirErr := st.pruneIdleTrackedInRoot(baseRoot, candidates)
	unlock()
	if firstErr != nil && dirErr != nil {
		return fmt.Errorf("residual paths %v (%v); %w", residual, firstErr, dirErr)
	}
	if firstErr != nil {
		return fmt.Errorf("residual paths %v: %w", residual, firstErr)
	}
	return dirErr
}

func releasePromotedRefsOnly(canonicalRoot string, promotedDirs []string) {
	st, unlock := lockRootDir(canonicalRoot)
	candidates := st.decrementPublishedRefs(promotedDirs)
	st.dropIdleTracked(candidates)
	unlock()
}

func untrackCommittedDirsOnly(canonicalRoot string, promotedDirs []string) {
	st, unlock := lockRootDir(canonicalRoot)
	st.untrackCommittedDirs(promotedDirs)
	unlock()
}

func dropIdleTrackedOnly(canonicalRoot string, promotedDirs []string) {
	st, unlock := lockRootDir(canonicalRoot)
	candidates := make(map[string]struct{}, len(promotedDirs))
	for _, rel := range promotedDirs {
		candidates[rel] = struct{}{}
	}
	st.dropIdleTracked(candidates)
	unlock()
}
