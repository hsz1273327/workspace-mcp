package publish

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/safefs"
)

type validatedSpec struct {
	spec      ArtifactSpec
	parentRel string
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

func validateSpecs(items []ArtifactSpec, limits Limits) ([]validatedSpec, error) {
	if len(items) == 0 {
		return nil, errcode.New(errcode.InvalidArtifact, "no artifacts to publish")
	}
	if limits.MaxArtifacts > 0 && len(items) > limits.MaxArtifacts {
		return nil, errcode.Newf(errcode.InvalidArtifact, "artifact count %d exceeds limit %d", len(items), limits.MaxArtifacts)
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]validatedSpec, 0, len(items))
	for _, item := range items {
		segs, err := safefs.ParseSafeRelSegments(item.RelPath, true)
		if err != nil {
			return nil, errcode.Wrap(errcode.InvalidArtifact, "invalid artifact relative path", err)
		}
		//Why: Reject case-variants of the reserved staging prefix so case-insensitive
		// filesystems (Windows, default macOS) cannot alias .workspace-mcp-stage.
		if strings.EqualFold(segs[0], stageDirName) {
			return nil, errcode.Newf(errcode.InvalidArtifact, "artifact path %q uses reserved staging prefix", item.RelPath)
		}
		cleanRel := filepath.ToSlash(filepath.Join(segs...))
		if _, dup := seen[cleanRel]; dup {
			return nil, errcode.Newf(errcode.PublishConflict, "duplicate artifact path %q in batch", cleanRel)
		}
		seen[cleanRel] = struct{}{}
		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		out = append(out, validatedSpec{
			spec:      ArtifactSpec{SourceRoot: item.SourceRoot, SourcePath: item.SourcePath, RelPath: cleanRel, MIME: item.MIME},
			parentRel: parentRel,
		})
	}
	return out, nil
}

func remainingBudget(limits Limits, totalBytes int64) (int64, error) {
	copyLimit := limits.MaxArtifactBytes
	if limits.MaxTotalBytes > 0 {
		rem := limits.MaxTotalBytes - totalBytes
		if rem <= 0 {
			return 0, errcode.Newf(errcode.InvalidArtifact, "total artifact size exceeds limit %d", limits.MaxTotalBytes)
		}
		if copyLimit <= 0 || rem < copyLimit {
			copyLimit = rem
		}
	}
	return copyLimit, nil
}

func verifyPublishedFile(destRoot *os.Root, targetRel string, stagedInfo os.FileInfo) error {
	finalInfo, err := destRoot.Lstat(targetRel)
	if err != nil {
		return err
	}
	if !finalInfo.Mode().IsRegular() || stagedInfo == nil || !os.SameFile(stagedInfo, finalInfo) {
		return fmt.Errorf("published file %q inode or type mismatch", targetRel)
	}
	return nil
}

func mapPublishLinkError(relPath string, linkErr, rbErr error) error {
	if errors.Is(linkErr, safefs.ErrAlreadyExists) {
		if rbErr != nil {
			return errcode.Wrap(errcode.PublishConflict, fmt.Sprintf("destination %q already exists (rollback failed: %v)", relPath, rbErr), linkErr)
		}
		return errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", relPath)
	}
	if errors.Is(linkErr, safefs.ErrResidualDestination) {
		if rbErr != nil {
			return errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed atomic artifact publish with residual %q (rollback failed: %v)", relPath, rbErr), linkErr)
		}
		return errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed atomic artifact publish with residual %q", relPath), linkErr)
	}
	if rbErr != nil {
		return errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("failed atomic artifact publish (rollback failed: %v)", rbErr), linkErr)
	}
	return errcode.Wrap(errcode.ExecFailed, "failed atomic artifact publish", linkErr)
}

func checkPublishConflicts(destRoot *os.Root, items []stagedItem) error {
	for _, item := range items {
		segs, err := safefs.ParseSafeRelSegments(item.spec.RelPath, true)
		if err != nil {
			return errcode.Wrap(errcode.InvalidArtifact, "invalid destination path", err)
		}
		parentExists := true
		for i := 0; i < len(segs)-1; i++ {
			prefix := filepath.Join(segs[:i+1]...)
			fi, statErr := destRoot.Lstat(prefix)
			if statErr != nil {
				if errors.Is(statErr, os.ErrNotExist) {
					parentExists = false
					break
				}
				return errcode.Wrap(errcode.ExecFailed, "failed checking destination directory", statErr)
			}
			if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
				return errcode.Newf(errcode.PublishConflict, "destination path %q collides with existing non-directory or symlink", item.spec.RelPath)
			}
		}
		if !parentExists {
			continue
		}
		if _, statErr := destRoot.Lstat(filepath.FromSlash(item.spec.RelPath)); statErr == nil {
			return errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", item.spec.RelPath)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return errcode.Wrap(errcode.ExecFailed, "failed checking destination path", statErr)
		}
	}
	return nil
}

func createTargetDirs(destRoot *os.Root, items []stagedItem) ([]safefs.CreatedDir, error) {
	createdDirs := make([]safefs.CreatedDir, 0)
	seenParents := make(map[string]struct{}, len(items))
	for _, item := range items {
		if item.parentRel == "" || item.parentRel == "." {
			continue
		}
		if _, ok := seenParents[item.parentRel]; ok {
			continue
		}
		sub, created, err := safefs.OpenPinnedSubdirTrackedInfo(destRoot, item.parentRel)
		createdDirs = append(createdDirs, created...)
		if sub != nil {
			_ = sub.Close()
		}
		if err != nil {
			return createdDirs, err
		}
		seenParents[item.parentRel] = struct{}{}
	}
	return createdDirs, nil
}

func rollbackInLock(destRoot *os.Root, moved []movedItem, createdDirs []safefs.CreatedDir) error {
	var residual []string
	var firstErr error
	parents := make([]string, 0, len(moved)+len(createdDirs))
	for i := len(moved) - 1; i >= 0; i-- {
		targetRel := filepath.FromSlash(moved[i].relPath)
		if p := filepath.Dir(targetRel); p != "." && p != "" {
			parents = append(parents, p)
		}
		curInfo, statErr := destRoot.Lstat(targetRel)
		if statErr != nil {
			if !errors.Is(statErr, os.ErrNotExist) {
				residual = append(residual, moved[i].relPath)
				if firstErr == nil {
					firstErr = statErr
				}
			}
			continue
		}
		if moved[i].fileInfo == nil || !os.SameFile(moved[i].fileInfo, curInfo) {
			residual = append(residual, moved[i].relPath)
			if firstErr == nil {
				firstErr = fmt.Errorf("published file %q inode changed before rollback", moved[i].relPath)
			}
			continue
		}
		if rmErr := destRoot.Remove(targetRel); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			residual = append(residual, moved[i].relPath)
			if firstErr == nil {
				firstErr = rmErr
			}
		}
	}
	for _, d := range createdDirs {
		if p := filepath.Dir(filepath.FromSlash(d.Rel)); p != "." && p != "" {
			parents = append(parents, p)
		}
	}
	dirErr := safefs.RemoveEmptyDirsVerifiedInRoot(destRoot, createdDirs)
	syncErr := syncDirChain(destRoot, parents, true)
	var fileErr error
	if firstErr != nil {
		fileErr = fmt.Errorf("residual paths %v: %w", residual, firstErr)
	}
	return errors.Join(fileErr, dirErr, syncErr)
}

func collectItemParents(items []stagedItem) []string {
	parents := make([]string, 0, len(items))
	for _, item := range items {
		if item.parentRel != "" && item.parentRel != "." {
			parents = append(parents, item.parentRel)
		}
	}
	return parents
}

// syncDirChain fsyncs every directory from deepest affected parent up through
// all intermediate ancestors and destRoot itself so nested directory creations
// and removals survive power loss.
func syncDirChain(destRoot *os.Root, parentRels []string, tolerateMissing bool) error {
	if destRoot == nil {
		return nil
	}
	dirSet := make(map[string]struct{}, len(parentRels))
	for _, rel := range parentRels {
		cur := filepath.ToSlash(filepath.Clean(rel))
		for cur != "" && cur != "." && cur != "/" {
			dirSet[cur] = struct{}{}
			idx := strings.LastIndex(cur, "/")
			if idx < 0 {
				break
			}
			cur = cur[:idx]
		}
	}
	dirs := make([]string, 0, len(dirSet))
	for d := range dirSet {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool {
		di, dj := strings.Count(dirs[i], "/"), strings.Count(dirs[j], "/")
		if di != dj {
			return di > dj
		}
		return dirs[i] > dirs[j]
	})
	for _, rel := range dirs {
		sub, err := safefs.OpenPinnedSubdirNoCreate(destRoot, filepath.FromSlash(rel))
		if err != nil {
			if tolerateMissing && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		sErr := syncDirFn(sub)
		_ = sub.Close()
		if sErr != nil {
			return sErr
		}
	}
	return syncDirFn(destRoot)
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
	liveStage, err := safefs.OpenPinnedSubdirNoCreate(liveRoot, filepath.Join(stageDirName, batch.batchID))
	if err != nil {
		return errcode.Wrap(errcode.ExecFailed, "staging batch directory unavailable before publish", err)
	}
	liveStageInfo, sErr := liveStage.Stat(".")
	_ = liveStage.Close()
	if sErr != nil || batch.stageRootInfo == nil || !os.SameFile(batch.stageRootInfo, liveStageInfo) {
		return errcode.New(errcode.ExecFailed, "staging batch directory inode changed between stage and publish")
	}
	for _, item := range batch.items {
		curInfo, stErr := batch.stageRoot.Lstat(item.stagedName)
		if stErr != nil {
			return errcode.Wrap(errcode.ExecFailed, fmt.Sprintf("staged temp file for %q unavailable before publish", item.spec.RelPath), stErr)
		}
		if !curInfo.Mode().IsRegular() || item.stagedInfo == nil || !os.SameFile(item.stagedInfo, curInfo) || curInfo.Size() != item.sizeBytes {
			return errcode.Newf(errcode.ExecFailed, "staged temp file for %q changed between stage and publish", item.spec.RelPath)
		}
	}
	return nil
}
