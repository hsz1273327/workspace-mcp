package publish

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

type pubCleanupToken struct {
	canonical string
	promoted  []string
	dropped   *atomic.Bool
}

type publishState uint8

const (
	pubStatePublished publishState = iota
	pubStateCommitted
	pubStateRollingBack
	pubStateRolledBack
)

// publishHandle synchronizes Commit and rollback for a published StagedBatch
// using an explicit lifecycle state machine so concurrent or repeated calls
// never race, never double-decrement pubRefs, and never commit after rollback begins.
type publishHandle struct {
	mu        sync.Mutex
	canonical string
	rootInfo  os.FileInfo
	records   []publishedRecord
	promoted  []string
	dropped   *atomic.Bool
	state     publishState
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
	//Why: Only a published batch that has never begun rolling back may
	// transition to committed; once rollback starts mutating files, commit()
	// must remain a no-op so failed rollbacks stay retryable and honest.
	if h.state != pubStatePublished {
		return
	}
	h.state = pubStateCommitted
	if h.dropped.CompareAndSwap(false, true) {
		//Why: Committed artifacts remain on disk permanently; remove their
		// ancestors from s.tracked so sibling Cleanup/rollback never rmdirs them.
		untrackCommittedDirsOnly(h.canonical, h.promoted)
	}
}

func (h *publishHandle) rollback() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.state == pubStateCommitted || h.state == pubStateRolledBack {
		return nil
	}
	h.state = pubStateRollingBack
	err := rollbackPublishedRecords(h.canonical, h.rootInfo, h.records, h.promoted, h.dropped)
	if err == nil {
		//Why: Only transition to pubStateRolledBack after a clean rollback so
		// failed attempts remain observable and retryable.
		h.state = pubStateRolledBack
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
			continue
		}
		if sErr := syncDirRoot(moved[i].dirRoot); sErr != nil {
			residual = append(residual, moved[i].relPath)
			if firstErr == nil {
				firstErr = sErr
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
		if remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			_ = dirRoot.Close()
			recordErr(rec.relPath, remErr)
			continue
		}
		if remErr == nil {
			if sErr := syncDirRoot(dirRoot); sErr != nil {
				recordErr(rec.relPath, sErr)
			}
		}
		_ = dirRoot.Close()
	}
	if firstErr != nil {
		//Why: Retain pubRefs and s.tracked entries while file removals have
		// residual errors (e.g. parent renamed away) so restoring the parent
		// and retrying rollback still prunes newly created empty directories.
		return fmt.Errorf("residual paths %v: %w", residual, firstErr)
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
	if dirErr == nil && len(promotedDirs) > 0 {
		dirErr = syncDirRoot(baseRoot)
	}
	return dirErr
}

// syncDirRoot fsyncs a pinned directory handle to persist link/unlink/rmdir
// metadata entries across power loss, ignoring unsupported-fsync errnos.
func syncDirRoot(dirRoot *os.Root) error {
	if dirRoot == nil {
		return nil
	}
	df, err := dirRoot.Open(".")
	if err != nil {
		return err
	}
	syncErr := df.Sync()
	closeErr := df.Close()
	if syncErr != nil {
		if errors.Is(syncErr, syscall.EINVAL) || errors.Is(syncErr, syscall.ENOSYS) || errors.Is(syncErr, syscall.ENOTSUP) {
			return closeErr
		}
		return syncErr
	}
	return closeErr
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

// syncPublishedDirs fsyncs each unique parent directory in batch (and destRoot
// when new subdirectories were created) so published entries survive power loss.
func syncPublishedDirs(batch *StagedBatch) error {
	syncedParents := make(map[string]struct{}, len(batch.items))
	for _, item := range batch.items {
		if _, done := syncedParents[item.parentRel]; done {
			continue
		}
		if err := syncDirRoot(item.dirRoot); err != nil {
			return err
		}
		syncedParents[item.parentRel] = struct{}{}
	}
	if len(batch.createdDirs) > 0 {
		if err := syncDirRoot(batch.destRoot); err != nil {
			return err
		}
	}
	return nil
}
