package publish

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

// Limits caps artifact count and byte budgets during staging and publishing.
type Limits struct {
	MaxArtifacts     int
	MaxArtifactBytes int64
	MaxTotalBytes    int64
}

// ArtifactSpec describes one staged source file to publish at RelPath under destRoot.
// When SourceRoot is non-empty, intermediate symlinks beneath SourceRoot are also rejected.
type ArtifactSpec struct {
	SourceRoot string
	SourcePath string
	RelPath    string
	MIME       string
}

// PublishedArtifact records a published artifact's relative path, MIME, and size.
type PublishedArtifact struct {
	Path      string `json:"path"`
	MIME      string `json:"mime"`
	SizeBytes int64  `json:"size_bytes"`
}

type stagedItem struct {
	spec       ArtifactSpec
	dirRoot    *os.Root
	parentRel  string
	stagedName string
	finalName  string
	sizeBytes  int64
	stagedInfo os.FileInfo
}

type movedItem struct {
	dirRoot   *os.Root
	finalName string
	relPath   string
	fileInfo  os.FileInfo
}

type publishedRecord struct {
	relPath    string
	parentInfo os.FileInfo
	fileInfo   os.FileInfo
}

// StagedBatch holds pre-staged temporary files and fd-pinned directory roots
// prepared outside WithPublishGate so PublishStaged can execute only metadata
// conflict checks and atomic renames inside the short publish critical section.
type StagedBatch struct {
	canonicalRoot string
	destRoot      *os.Root
	rootInfo      os.FileInfo
	items         []stagedItem
	createdDirs   []safefs.CreatedDir
	closed        bool
}

// Cleanup removes any unpublished staged temp files, prunes newly created empty
// directories through the pinned destRoot, and closes all open root handles.
// Returns a non-nil error listing residual paths if any removal fails.
func (b *StagedBatch) Cleanup() error {
	if b == nil || b.closed {
		return nil
	}
	b.closed = true
	st, unlock := lockRootDir(b.canonicalRoot)
	defer unlock()
	var residual []string
	var firstErr error
	parentRels := make([]string, 0, len(b.items))
	for _, item := range b.items {
		parentRels = append(parentRels, item.parentRel)
		if rmErr := item.dirRoot.Remove(item.stagedName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			stagedRel := item.stagedName
			if item.parentRel != "." && item.parentRel != "" {
				stagedRel = filepath.ToSlash(filepath.Join(item.parentRel, item.stagedName))
			}
			residual = append(residual, stagedRel)
			if firstErr == nil {
				firstErr = rmErr
			}
		}
		_ = item.dirRoot.Close()
	}
	toPrune := st.releaseAndSelectPruneDirs(parentRels, b.createdDirs)
	dirErr := safefs.RemoveEmptyDirsVerifiedInRoot(b.destRoot, toPrune)
	if b.destRoot != nil {
		_ = b.destRoot.Close()
	}
	if firstErr != nil && dirErr != nil {
		return fmt.Errorf("residual staged files %v (%v); %w", residual, firstErr, dirErr)
	}
	if firstErr != nil {
		return fmt.Errorf("residual staged files %v: %w", residual, firstErr)
	}
	return dirErr
}

func attachCleanupErr(baseErr, cleanupErr error) error {
	if cleanupErr == nil {
		return baseErr
	}
	var ce *errcode.Error
	if errors.As(baseErr, &ce) && ce != nil && ce.Code != "" {
		msg := fmt.Sprintf("%s (cleanup failed: %v)", ce.Message, cleanupErr)
		if ce.Cause != nil {
			return errcode.Wrap(ce.Code, msg, ce.Cause)
		}
		return errcode.New(ce.Code, msg)
	}
	return fmt.Errorf("%w (cleanup failed: %v)", baseErr, cleanupErr)
}

// Stage copies and fsyncs items onto the destination filesystem under a single
// fd-pinned destRoot. Callers can run Stage outside WithPublishGate, then invoke
// PublishStaged inside the lock (or call batch.Cleanup() if aborted before publish).
func Stage(destRoot string, items []ArtifactSpec, limits Limits) (*StagedBatch, error) {
	pinnedRoot, canonicalRoot, err := safefs.OpenPinnedRoot(destRoot)
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidParams, "invalid publish destination root", err)
	}
	rootInfo, err := pinnedRoot.Stat(".")
	if err != nil {
		_ = pinnedRoot.Close()
		return nil, errcode.Wrap(errcode.InvalidParams, "failed stating publish destination root", err)
	}
	if len(items) == 0 {
		_ = pinnedRoot.Close()
		return nil, errcode.New(errcode.InvalidArtifact, "no artifacts to publish")
	}
	if limits.MaxArtifacts > 0 && len(items) > limits.MaxArtifacts {
		_ = pinnedRoot.Close()
		return nil, errcode.Newf(errcode.InvalidArtifact, "artifact count %d exceeds limit %d", len(items), limits.MaxArtifacts)
	}

	batch := &StagedBatch{
		canonicalRoot: canonicalRoot,
		destRoot:      pinnedRoot,
		rootInfo:      rootInfo,
		items:         make([]stagedItem, 0, len(items)),
	}
	seenRel := make(map[string]struct{}, len(items))
	var totalBytes int64

	for _, item := range items {
		segs, segErr := safefs.ParseSafeRelSegments(item.RelPath, true)
		if segErr != nil {
			return nil, attachCleanupErr(errcode.Wrap(errcode.InvalidArtifact, "invalid artifact relative path", segErr), batch.Cleanup())
		}
		cleanRel := filepath.ToSlash(filepath.Join(segs...))
		if _, dup := seenRel[cleanRel]; dup {
			return nil, attachCleanupErr(errcode.Newf(errcode.PublishConflict, "duplicate artifact path %q in batch", cleanRel), batch.Cleanup())
		}
		seenRel[cleanRel] = struct{}{}

		//Why: Bound each copy by the remaining MaxTotalBytes budget before creating
		// directories or temp files so budget exhaustion leaves no extra filesystem churn.
		copyLimit := limits.MaxArtifactBytes
		if limits.MaxTotalBytes > 0 {
			remaining := limits.MaxTotalBytes - totalBytes
			if remaining <= 0 {
				return nil, attachCleanupErr(errcode.Newf(errcode.InvalidArtifact, "total artifact size exceeds limit %d", limits.MaxTotalBytes), batch.Cleanup())
			}
			if copyLimit <= 0 || remaining < copyLimit {
				copyLimit = remaining
			}
		}
		src, srcErr := openSourceNoFollow(item.SourceRoot, item.SourcePath)
		if srcErr != nil {
			return nil, attachCleanupErr(srcErr, batch.Cleanup())
		}

		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		//Why: Serialize only directory creation + empty temp-file creation + dir pinning
		// per canonicalRoot so concurrent Cleanup cannot unlink a directory between
		// OpenPinnedSubdirTrackedInfo and createStagedFileInRoot, while keeping io.Copy unlocked.
		st, unlock := lockRootDir(canonicalRoot)
		dirRoot, created, dirErr := safefs.OpenPinnedSubdirTrackedInfo(pinnedRoot, parentRel)
		batch.createdDirs = append(batch.createdDirs, created...)
		if dirErr != nil {
			unlock()
			_ = src.Close()
			cErr := batch.Cleanup()
			if errors.Is(dirErr, safefs.ErrDestinationCollision) {
				return nil, attachCleanupErr(errcode.Wrap(errcode.PublishConflict, "destination directory collides with existing file or symlink", dirErr), cErr)
			}
			return nil, attachCleanupErr(errcode.Wrap(errcode.ExecFailed, "failed preparing target directory", dirErr), cErr)
		}
		stagedName, tmp, tmpErr := createStagedFileInRoot(dirRoot)
		if tmpErr != nil {
			unlock()
			_ = dirRoot.Close()
			_ = src.Close()
			return nil, attachCleanupErr(errcode.Wrap(errcode.ExecFailed, "failed creating staging file", tmpErr), batch.Cleanup())
		}
		st.pinDir(parentRel)
		batch.items = append(batch.items, stagedItem{
			spec:       ArtifactSpec{SourceRoot: item.SourceRoot, SourcePath: item.SourcePath, RelPath: cleanRel, MIME: item.MIME},
			dirRoot:    dirRoot,
			parentRel:  parentRel,
			stagedName: stagedName,
			finalName:  segs[len(segs)-1],
		})
		unlock()

		n, stagedInfo, copyErr := copyToOpenStagedFile(src, tmp, copyLimit)
		if copyErr != nil {
			return nil, attachCleanupErr(copyErr, batch.Cleanup())
		}
		totalBytes += n
		batch.items[len(batch.items)-1].sizeBytes = n
		batch.items[len(batch.items)-1].stagedInfo = stagedInfo
	}
	return batch, nil
}

// PublishStaged executes the short critical-section phase (metadata conflict check
// + atomic no-overwrite link/remove + rollback on failure) for a pre-staged batch.
func PublishStaged(batch *StagedBatch) ([]PublishedArtifact, func() error, error) {
	if batch == nil || batch.closed || len(batch.items) == 0 {
		return nil, nil, errcode.New(errcode.InvalidArtifact, "no staged artifacts to publish")
	}
	if err := verifyStagedHandles(batch); err != nil {
		return nil, nil, attachCleanupErr(err, batch.Cleanup())
	}

	// Pre-publish metadata conflict check inside pinned roots before any rename.
	for _, item := range batch.items {
		if _, statErr := item.dirRoot.Lstat(item.finalName); statErr == nil {
			return nil, nil, attachCleanupErr(errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", item.spec.RelPath), batch.Cleanup())
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, nil, attachCleanupErr(errcode.Wrap(errcode.ExecFailed, "failed checking destination path", statErr), batch.Cleanup())
		}
	}

	moved := make([]movedItem, 0, len(batch.items))
	out := make([]PublishedArtifact, 0, len(batch.items))
	for _, item := range batch.items {
		if err := safefs.RenameNoOverwriteInRoot(item.dirRoot, item.stagedName, item.finalName); err != nil {
			rollbackErr := errors.Join(removeMoved(moved), batch.Cleanup())
			if errors.Is(err, safefs.ErrAlreadyExists) {
				if rollbackErr != nil {
					return nil, nil, errcode.Wrap(errcode.PublishConflict, fmt.Sprintf("destination %q already exists (rollback failed: %v)", item.spec.RelPath, rollbackErr), err)
				}
				return nil, nil, errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", item.spec.RelPath)
			}
			if errors.Is(err, safefs.ErrResidualDestination) {
				if rollbackErr != nil {
					return nil, nil, errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed atomic artifact publish with residual %q (rollback failed: %v)", item.spec.RelPath, rollbackErr), err)
				}
				return nil, nil, errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed atomic artifact publish with residual %q", item.spec.RelPath), err)
			}
			if rollbackErr != nil {
				return nil, nil, errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed atomic artifact publish (rollback failed: %v)", rollbackErr), err)
			}
			return nil, nil, errcode.Wrap(errcode.ExecFailed, "failed atomic artifact publish", err)
		}
		//Why: Verify the linked destination is still the exact regular staged file
		// (same inode, non-symlink) so a TOCTOU swap of stagedName before Link fails closed.
		finalInfo, fErr := item.dirRoot.Lstat(item.finalName)
		if fErr != nil || !finalInfo.Mode().IsRegular() || item.stagedInfo == nil || !os.SameFile(item.stagedInfo, finalInfo) {
			rollbackErr := errors.Join(removeMoved(moved), batch.Cleanup())
			//Why: The rename already succeeded, so item.finalName is a residual if
			// identity mismatch prevents safe deletion; always report it explicitly.
			msg := fmt.Sprintf("published artifact %q failed identity verification (residual path %q)", item.spec.RelPath, item.spec.RelPath)
			if rollbackErr != nil {
				msg = fmt.Sprintf("%s (rollback failed: %v)", msg, rollbackErr)
			}
			return nil, nil, errcode.Wrap(errcode.ExecFailed, msg, fErr)
		}
		moved = append(moved, movedItem{dirRoot: item.dirRoot, finalName: item.finalName, relPath: item.spec.RelPath, fileInfo: item.stagedInfo})
		out = append(out, PublishedArtifact{Path: item.spec.RelPath, MIME: item.spec.MIME, SizeBytes: item.sizeBytes})
	}

	//Why: Capture inode identities using the verified stagedInfo and checked parent
	// handle so post-publish rollback never binds to a concurrently swapped inode.
	records := make([]publishedRecord, len(batch.items))
	for i, item := range batch.items {
		parentInfo, pErr := item.dirRoot.Stat(".")
		if pErr != nil {
			rollbackErr := errors.Join(removeMoved(moved), batch.Cleanup())
			if rollbackErr != nil {
				return nil, nil, errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed stating published parent directory (rollback failed: %v)", rollbackErr), pErr)
			}
			return nil, nil, errcode.Wrap(errcode.ExecFailed, "failed stating published parent directory", pErr)
		}
		records[i] = publishedRecord{relPath: item.spec.RelPath, parentInfo: parentInfo, fileInfo: item.stagedInfo}
	}
	createdRecs := append([]safefs.CreatedDir(nil), batch.createdDirs...)

	// Close pinned handles after successful publish; rollback re-pins without EvalSymlinks.
	batch.closed = true
	parentRels := make([]string, 0, len(batch.items))
	for _, item := range batch.items {
		parentRels = append(parentRels, item.parentRel)
		_ = item.dirRoot.Close()
	}
	st, unlock := lockRootDir(batch.canonicalRoot)
	adoptedDirs := st.releasePublishedDirs(parentRels)
	unlock()
	createdRecs = append(createdRecs, adoptedDirs...)
	if batch.destRoot != nil {
		_ = batch.destRoot.Close()
	}
	canonicalRoot := batch.canonicalRoot
	rootInfo := batch.rootInfo
	rollback := func() error {
		return rollbackPublishedRecords(canonicalRoot, rootInfo, records, createdRecs)
	}
	return out, rollback, nil
}

// StageAndPublish is a convenience wrapper that runs Stage followed by PublishStaged.
func StageAndPublish(destRoot string, items []ArtifactSpec, limits Limits) ([]PublishedArtifact, func() error, error) {
	batch, err := Stage(destRoot, items, limits)
	if err != nil {
		return nil, nil, err
	}
	return PublishStaged(batch)
}

func openSourceNoFollow(srcRoot, srcPath string) (*os.File, error) {
	var (
		src *os.File
		err error
	)
	if srcRoot != "" {
		src, _, err = safefs.OpenRegularNoFollowUnderBase(srcRoot, srcPath)
	} else {
		src, _, err = safefs.OpenRegularNoFollow(srcPath)
	}
	if err != nil {
		return nil, errcode.Wrap(errcode.InvalidArtifact, "source artifact must be a regular non-symlink file", err)
	}
	return src, nil
}

func copyToOpenStagedFile(src, tmp *os.File, maxBytes int64) (int64, os.FileInfo, error) {
	defer func() { _ = src.Close() }()
	var r io.Reader = src
	if maxBytes > 0 {
		limit := maxBytes
		if limit < math.MaxInt64 {
			limit++
		}
		r = io.LimitReader(src, limit)
	}
	n, copyErr := io.Copy(tmp, r)
	if copyErr != nil {
		_ = tmp.Close()
		return 0, nil, errcode.Wrap(errcode.ExecFailed, "failed staging artifact", copyErr)
	}
	if maxBytes > 0 && n > maxBytes {
		_ = tmp.Close()
		return 0, nil, errcode.Newf(errcode.InvalidArtifact, "artifact size exceeds limit of %d bytes", maxBytes)
	}
	//Why: Match workspace outbox export permissions (0644) via fd-based Chmod so
	// external OS consumers can read published artifacts without TOCTOU races.
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return 0, nil, errcode.Wrap(errcode.ExecFailed, "failed setting staged artifact mode", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return 0, nil, errcode.Wrap(errcode.ExecFailed, "failed syncing staged artifact", err)
	}
	//Why: Capture the staged temp file's fd-backed FileInfo before close so
	// verifyStagedHandles and removeMoved can verify inode/type/size before rename or rollback.
	stagedInfo, statErr := tmp.Stat()
	if statErr != nil {
		_ = tmp.Close()
		return 0, nil, errcode.Wrap(errcode.ExecFailed, "failed stating staged artifact", statErr)
	}
	if err := tmp.Close(); err != nil {
		return 0, nil, errcode.Wrap(errcode.ExecFailed, "failed closing staged artifact", err)
	}
	return n, stagedInfo, nil
}

func createStagedFileInRoot(dirRoot *os.Root) (string, *os.File, error) {
	var rnd [8]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, err := rand.Read(rnd[:]); err != nil {
			return "", nil, err
		}
		name := ".workspace-mcp-stage-" + hex.EncodeToString(rnd[:])
		f, err := dirRoot.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err == nil {
			return name, f, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return "", nil, err
		}
	}
	return "", nil, fmt.Errorf("exhausted staging filename attempts")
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

func rollbackPublishedRecords(canonicalRoot string, expectedRootInfo os.FileInfo, records []publishedRecord, createdDirs []safefs.CreatedDir) error {
	allRels := make([]string, len(records))
	for i, rec := range records {
		allRels[i] = rec.relPath
	}
	//Why: OpenPinnedDir rejects symlinks in canonicalRoot, and verifying os.SameFile
	// against the staged root inode rejects a post-publish real-directory swap as well.
	baseRoot, _, err := safefs.OpenPinnedDir(canonicalRoot, "")
	if err != nil {
		return fmt.Errorf("residual paths %v: %w", allRels, err)
	}
	defer func() { _ = baseRoot.Close() }()

	openedInfo, statErr := baseRoot.Stat(".")
	if statErr != nil || expectedRootInfo == nil || !os.SameFile(expectedRootInfo, openedInfo) {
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
	toPrune := st.releaseAndSelectPruneDirs(nil, createdDirs)
	dirErr := safefs.RemoveEmptyDirsVerifiedInRoot(baseRoot, toPrune)
	unlock()
	if firstErr != nil && dirErr != nil {
		return fmt.Errorf("residual paths %v (%v); %w", residual, firstErr, dirErr)
	}
	if firstErr != nil {
		return fmt.Errorf("residual paths %v: %w", residual, firstErr)
	}
	return dirErr
}

// verifyStagedHandles re-opens canonicalRoot and each item's parent directory
// under the live path and verifies os.SameFile against the handles pinned during
// Stage.
// Why: Stage runs outside the publish critical section; if the destination root
// or an intermediate directory is renamed/replaced before PublishStaged, cached
// dirRoot handles would otherwise publish into the moved directory.
func verifyStagedHandles(batch *StagedBatch) error {
	liveRoot, _, err := safefs.OpenPinnedDir(batch.canonicalRoot, "")
	if err != nil {
		return errcode.Wrap(errcode.ExecFailed, "destination root unavailable before publish", err)
	}
	defer func() { _ = liveRoot.Close() }()

	liveRootInfo, err := liveRoot.Stat(".")
	if err != nil || batch.rootInfo == nil || !os.SameFile(batch.rootInfo, liveRootInfo) {
		return errcode.New(errcode.ExecFailed, "destination root inode changed between stage and publish")
	}
	if batch.destRoot != nil {
		stagedRootInfo, sErr := batch.destRoot.Stat(".")
		if sErr != nil || !os.SameFile(stagedRootInfo, liveRootInfo) {
			return errcode.New(errcode.ExecFailed, "staged destination root handle no longer matches live root")
		}
	}
	for _, item := range batch.items {
		segs, segErr := safefs.ParseSafeRelSegments(item.spec.RelPath, true)
		if segErr != nil {
			return errcode.Wrap(errcode.InvalidArtifact, "invalid staged destination path", segErr)
		}
		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		liveParent, openErr := safefs.OpenPinnedSubdirNoCreate(liveRoot, parentRel)
		if openErr != nil {
			return errcode.Wrap(errcode.ExecFailed, "staged destination parent directory changed before publish", openErr)
		}
		liveParentInfo, pErr := liveParent.Stat(".")
		_ = liveParent.Close()
		stagedParentInfo, spErr := item.dirRoot.Stat(".")
		if pErr != nil || spErr != nil || !os.SameFile(stagedParentInfo, liveParentInfo) {
			return errcode.Newf(errcode.ExecFailed, "staged parent directory for %q changed between stage and publish", item.spec.RelPath)
		}
		//Why: Re-verify the staged temp file's type, inode, and size right before
		// rename so a symlink or file replacement of .workspace-mcp-stage-* after
		// Stage fails closed instead of publishing attacker-controlled content.
		curStagedInfo, stErr := item.dirRoot.Lstat(item.stagedName)
		if stErr != nil {
			return errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("staged temp file for %q unavailable before publish", item.spec.RelPath), stErr)
		}
		if !curStagedInfo.Mode().IsRegular() || item.stagedInfo == nil || !os.SameFile(item.stagedInfo, curStagedInfo) || curStagedInfo.Size() != item.sizeBytes {
			return errcode.Newf(errcode.ExecFailed, "staged temp file for %q changed between stage and publish", item.spec.RelPath)
		}
	}
	return nil
}
