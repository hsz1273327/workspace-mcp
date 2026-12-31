package publish

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

const stageDirName = ".workspace-mcp-stage"

// verifyPublishedFileFn is overridden only in unit tests to simulate post-link verification failures.
var verifyPublishedFileFn = verifyPublishedFile

// syncDirFn is overridden only in unit tests to simulate directory fsync failures.
var syncDirFn = syncDirRoot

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
	parentRel  string
	stagedName string
	sizeBytes  int64
	stagedInfo os.FileInfo
}

type movedItem struct {
	relPath  string
	fileInfo os.FileInfo
}

// StagedBatch holds pre-staged temporary files inside a private per-batch
// staging directory (<destRoot>/.workspace-mcp-stage/<batch-id>/) prepared
// outside WithPublishGate without creating any target subdirectories.
//
// Why: Lifecycle progression is tracked by a single explicit BatchState enum
// validated through transitionTo; StagedBatch is a single-owner handle whose
// publish critical section is serialized by the caller's WithPublishGate.
type StagedBatch struct {
	canonicalRoot string
	destRoot      *os.Root
	rootInfo      os.FileInfo
	stageParent   *os.Root
	batchID       string
	stageRoot     *os.Root
	stageRootInfo os.FileInfo
	items         []stagedItem
	state         BatchState
}

// Cleanup removes any unpublished staged temp files and the private per-batch
// staging directory, then closes all open root handles. Retry-safe on residual errors.
// On terminal states (StateCommitted, StateClosed), Cleanup is a safe idempotent no-op.
func (b *StagedBatch) Cleanup() error {
	if b == nil || b.state.isTerminal() {
		return nil
	}
	if err := b.transitionTo(StateCleaningUp); err != nil {
		return err
	}
	err := b.releaseStagingResources()
	if err != nil {
		return err
	}
	return b.transitionTo(StateClosed)
}

func (b *StagedBatch) releaseStagingResources() error {
	var residual []string
	var firstErr error
	remaining := make([]stagedItem, 0)
	for _, item := range b.items {
		if b.stageRoot == nil {
			continue
		}
		if rmErr := b.stageRoot.Remove(item.stagedName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			residual = append(residual, filepath.ToSlash(filepath.Join(stageDirName, b.batchID, item.stagedName)))
			if firstErr == nil {
				firstErr = rmErr
			}
			remaining = append(remaining, item)
		}
	}
	b.items = remaining
	if firstErr != nil {
		return fmt.Errorf("residual staged files %v: %w", residual, firstErr)
	}
	if b.stageRoot != nil {
		_ = b.stageRoot.Close()
		b.stageRoot = nil
	}
	if b.stageParent != nil && b.batchID != "" {
		if rmErr := b.stageParent.Remove(b.batchID); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			return fmt.Errorf("residual staging dir %s/%s: %w", stageDirName, b.batchID, rmErr)
		}
		_ = b.stageParent.Close()
		b.stageParent = nil
	}
	if b.destRoot != nil {
		//Why: Never unlink the shared .workspace-mcp-stage wrapper from per-batch
		// Cleanup; removing it without cross-batch locking would detach a concurrent
		// Stage that already opened stageParent before creating its batchID subdir.
		_ = b.destRoot.Close()
		b.destRoot = nil
	}
	return nil
}

func (b *StagedBatch) forceCloseHandles() {
	if b.stageRoot != nil {
		_ = b.stageRoot.Close()
		b.stageRoot = nil
	}
	if b.stageParent != nil {
		_ = b.stageParent.Close()
		b.stageParent = nil
	}
	if b.destRoot != nil {
		_ = b.destRoot.Close()
		b.destRoot = nil
	}
	b.items = nil
}

// discardCleanup cleans up a non-committed batch that will never be returned to
// the caller, force-closing handles even if filesystem removal reports a residual error.
func (b *StagedBatch) discardCleanup() error {
	if b == nil || b.state.isTerminal() {
		return nil
	}
	err := b.Cleanup()
	if err != nil && !b.state.isTerminal() {
		b.forceCloseHandles()
		_ = b.transitionTo(StateClosed)
	}
	return err
}

// Stage copies and fsyncs items into a private per-batch staging directory on
// the destination filesystem under a single fd-pinned destRoot. No target
// subdirectories are created outside WithPublishGate.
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
	parsed, err := validateSpecs(items, limits)
	if err != nil {
		_ = pinnedRoot.Close()
		return nil, err
	}

	stageParent, batchID, stageRoot, stageRootInfo, err := createPrivateStageDir(pinnedRoot)
	if err != nil {
		_ = pinnedRoot.Close()
		return nil, errcode.Wrap(errcode.ExecFailed, "failed preparing staging directory", err)
	}
	batch := &StagedBatch{
		canonicalRoot: canonicalRoot,
		destRoot:      pinnedRoot,
		rootInfo:      rootInfo,
		stageParent:   stageParent,
		batchID:       batchID,
		stageRoot:     stageRoot,
		stageRootInfo: stageRootInfo,
		items:         make([]stagedItem, 0, len(parsed)),
		state:         StateStaging,
	}

	var totalBytes int64
	for idx, p := range parsed {
		copyLimit, budgetErr := remainingBudget(limits, totalBytes)
		if budgetErr != nil {
			return nil, attachCleanupErr(budgetErr, batch.discardCleanup())
		}
		src, srcErr := openSourceNoFollow(p.spec.SourceRoot, p.spec.SourcePath)
		if srcErr != nil {
			return nil, attachCleanupErr(srcErr, batch.discardCleanup())
		}
		stagedName := fmt.Sprintf("item-%d", idx)
		tmp, tmpErr := stageRoot.OpenFile(stagedName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if tmpErr != nil {
			_ = src.Close()
			return nil, attachCleanupErr(errcode.Wrap(errcode.ExecFailed, "failed creating staging file", tmpErr), batch.discardCleanup())
		}
		batch.items = append(batch.items, stagedItem{
			spec:       p.spec,
			parentRel:  p.parentRel,
			stagedName: stagedName,
		})
		n, stagedInfo, copyErr := copyToOpenStagedFile(src, tmp, copyLimit)
		if copyErr != nil {
			return nil, attachCleanupErr(copyErr, batch.discardCleanup())
		}
		totalBytes += n
		batch.items[len(batch.items)-1].sizeBytes = n
		batch.items[len(batch.items)-1].stagedInfo = stagedInfo
	}
	if err := batch.transitionTo(StateStaged); err != nil {
		return nil, attachCleanupErr(errcode.Wrap(errcode.ExecFailed, "failed finalizing staged batch", err), batch.discardCleanup())
	}
	return batch, nil
}

// PublishStaged executes the short critical-section phase inside WithPublishGate:
// pre-publish conflict check, target directory creation, atomic no-overwrite
// link/unlink, full-ancestor directory fsync, and synchronous in-lock rollback
// on mid-batch failure. Once PublishStaged returns nil, the batch is in the
// immutable StateCommitted terminal state.
func PublishStaged(batch *StagedBatch) ([]PublishedArtifact, error) {
	if batch == nil {
		return nil, errcode.New(errcode.InvalidArtifact, "no staged artifacts to publish")
	}
	//Why: Validate lifecycle state before len(batch.items) because releaseStagingResources
	// clears items on committed and cleaned-up batches; checking items first would mask
	// the explicit terminal/cleanup state error with a generic empty-batch message.
	if batch.state != StateStaged {
		return nil, errcode.Newf(errcode.InvalidArtifact, "cannot publish batch in state %s", batch.state)
	}
	if len(batch.items) == 0 {
		return nil, errcode.New(errcode.InvalidArtifact, "no staged artifacts to publish")
	}
	if err := batch.transitionTo(StatePublishing); err != nil {
		return nil, errcode.Wrap(errcode.InvalidArtifact, "invalid batch publish transition", err)
	}

	failAndCleanup := func(baseErr error) ([]PublishedArtifact, error) {
		_ = batch.transitionTo(StateRollingBack)
		return nil, attachCleanupErr(baseErr, batch.Cleanup())
	}
	rollbackAndCleanup := func(moved []movedItem, createdDirs []safefs.CreatedDir) error {
		_ = batch.transitionTo(StateRollingBack)
		return errors.Join(rollbackInLock(batch.destRoot, moved, createdDirs), batch.Cleanup())
	}

	if err := verifyStagedHandles(batch); err != nil {
		return failAndCleanup(err)
	}
	if err := checkPublishConflicts(batch.destRoot, batch.items); err != nil {
		return failAndCleanup(err)
	}

	createdDirs, err := createTargetDirs(batch.destRoot, batch.items)
	if err != nil {
		rbErr := rollbackAndCleanup(nil, createdDirs)
		if errors.Is(err, safefs.ErrDestinationCollision) {
			return nil, attachCleanupErr(errcode.Wrap(errcode.PublishConflict, "destination directory collides with existing file or symlink", err), rbErr)
		}
		return nil, attachCleanupErr(errcode.Wrap(errcode.ExecFailed, "failed preparing target directory", err), rbErr)
	}

	moved := make([]movedItem, 0, len(batch.items))
	out := make([]PublishedArtifact, 0, len(batch.items))
	for _, item := range batch.items {
		stagedRel := filepath.Join(stageDirName, batch.batchID, item.stagedName)
		targetRel := filepath.FromSlash(item.spec.RelPath)
		if linkErr := safefs.RenameNoOverwriteInRoot(batch.destRoot, stagedRel, targetRel); linkErr != nil {
			rbErr := rollbackAndCleanup(moved, createdDirs)
			return nil, mapPublishLinkError(item.spec.RelPath, linkErr, rbErr)
		}
		//Why: Track the linked item in moved before post-link verification so a
		// verification failure still rolls back the newly linked file (guarded by
		// os.SameFile inside rollbackInLock) and allows newly created parent dirs
		// to be pruned cleanly.
		moved = append(moved, movedItem{relPath: item.spec.RelPath, fileInfo: item.stagedInfo})
		if fErr := verifyPublishedFileFn(batch.destRoot, targetRel, item.stagedInfo); fErr != nil {
			rbErr := rollbackAndCleanup(moved, createdDirs)
			msg := fmt.Sprintf("published artifact %q failed identity verification", item.spec.RelPath)
			if rbErr != nil {
				msg = fmt.Sprintf("%s (rollback failed: %v)", msg, rbErr)
			}
			return nil, errcode.Wrap(errcode.ExecFailed, msg, fErr)
		}
		out = append(out, PublishedArtifact{Path: item.spec.RelPath, MIME: item.spec.MIME, SizeBytes: item.sizeBytes})
	}

	if sErr := syncDirChain(batch.destRoot, collectItemParents(batch.items), false); sErr != nil {
		rbErr := rollbackAndCleanup(moved, createdDirs)
		if rbErr != nil {
			return nil, errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed syncing published directories (rollback failed: %v)", rbErr), sErr)
		}
		return nil, errcode.Wrap(errcode.ExecFailed, "failed syncing published directories", sErr)
	}

	//Why: Commit point reached — transition to immutable StateCommitted before
	// best-effort staging dir release so cleanup errors can never trigger rollback
	// or downgrade the committed state.
	_ = batch.transitionTo(StateCommitted)
	if err := batch.releaseStagingResources(); err != nil {
		batch.forceCloseHandles()
	}
	return out, nil
}

// StageAndPublish is a convenience wrapper that stages and publishes a batch.
func StageAndPublish(destRoot string, items []ArtifactSpec, limits Limits) ([]PublishedArtifact, error) {
	batch, err := Stage(destRoot, items, limits)
	if err != nil {
		return nil, err
	}
	out, err := PublishStaged(batch)
	if err != nil {
		_ = batch.discardCleanup()
		return nil, err
	}
	return out, nil
}

func createPrivateStageDir(pinnedRoot *os.Root) (*os.Root, string, *os.Root, os.FileInfo, error) {
	if err := pinnedRoot.Mkdir(stageDirName, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, "", nil, nil, err
	}
	fi, err := pinnedRoot.Lstat(stageDirName)
	if err != nil {
		return nil, "", nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return nil, "", nil, nil, fmt.Errorf("%s is not a real directory", stageDirName)
	}
	stageParent, err := pinnedRoot.OpenRoot(stageDirName)
	if err != nil {
		return nil, "", nil, nil, err
	}
	openedInfo, err := stageParent.Stat(".")
	if err != nil || !os.SameFile(fi, openedInfo) {
		_ = stageParent.Close()
		if err != nil {
			return nil, "", nil, nil, err
		}
		return nil, "", nil, nil, fmt.Errorf("%s changed concurrently", stageDirName)
	}

	var rnd [8]byte
	for attempt := 0; attempt < 8; attempt++ {
		if _, rErr := rand.Read(rnd[:]); rErr != nil {
			_ = stageParent.Close()
			return nil, "", nil, nil, rErr
		}
		batchID := hex.EncodeToString(rnd[:])
		if mkErr := stageParent.Mkdir(batchID, 0o700); mkErr != nil {
			if errors.Is(mkErr, os.ErrExist) {
				continue
			}
			_ = stageParent.Close()
			return nil, "", nil, nil, mkErr
		}
		stageRoot, openErr := stageParent.OpenRoot(batchID)
		if openErr != nil {
			_ = stageParent.Remove(batchID)
			_ = stageParent.Close()
			return nil, "", nil, nil, openErr
		}
		stageInfo, statErr := stageRoot.Stat(".")
		if statErr != nil {
			_ = stageRoot.Close()
			_ = stageParent.Remove(batchID)
			_ = stageParent.Close()
			return nil, "", nil, nil, statErr
		}
		return stageParent, batchID, stageRoot, stageInfo, nil
	}
	_ = stageParent.Close()
	return nil, "", nil, nil, fmt.Errorf("exhausted staging batch directory attempts")
}
