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
	"sort"
	"strings"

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
	stagedName string
	finalName  string
	sizeBytes  int64
}

type movedItem struct {
	dirRoot   *os.Root
	finalName string
	relPath   string
}

// StageAndPublish copies items onto the destination filesystem using fd-pinned
// os.Root directories (eliminating symlink-swap TOCTOU), rejects symlink/non-regular
// sources, checks conflicts before moving, atomically publishes without overwrite,
// and rolls back already-moved files on mid-batch failure.
func StageAndPublish(destRoot string, items []ArtifactSpec, limits Limits) ([]PublishedArtifact, func() error, error) {
	canonicalRoot, err := safefs.CanonicalDirRoot(destRoot)
	if err != nil {
		return nil, nil, errcode.Wrap(errcode.InvalidParams, "invalid publish destination root", err)
	}
	if len(items) == 0 {
		return nil, nil, errcode.New(errcode.InvalidArtifact, "no artifacts to publish")
	}
	if limits.MaxArtifacts > 0 && len(items) > limits.MaxArtifacts {
		return nil, nil, errcode.Newf(errcode.InvalidArtifact, "artifact count %d exceeds limit %d", len(items), limits.MaxArtifacts)
	}

	staged, createdDirs, err := stageAll(canonicalRoot, items, limits)
	if err != nil {
		return nil, nil, err
	}
	cleanupStagedAndRoots := func(closeRoots bool) {
		for _, item := range staged {
			_ = item.dirRoot.Remove(item.stagedName)
			if closeRoots {
				_ = item.dirRoot.Close()
			}
		}
		removeEmptyDirsDepthFirst(canonicalRoot, createdDirs)
	}

	// Pre-publish metadata conflict check inside pinned roots before any rename.
	for _, item := range staged {
		if _, statErr := item.dirRoot.Lstat(item.finalName); statErr == nil {
			cleanupStagedAndRoots(true)
			return nil, nil, errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", item.spec.RelPath)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			cleanupStagedAndRoots(true)
			return nil, nil, errcode.Wrap(errcode.ExecFailed, "failed checking destination path", statErr)
		}
	}

	moved := make([]movedItem, 0, len(staged))
	out := make([]PublishedArtifact, 0, len(staged))
	for _, item := range staged {
		if err := safefs.RenameNoOverwriteInRoot(item.dirRoot, item.stagedName, item.finalName); err != nil {
			rollbackErr := removeMoved(moved)
			cleanupStagedAndRoots(true)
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
		moved = append(moved, movedItem{
			dirRoot:   item.dirRoot,
			finalName: item.finalName,
			relPath:   item.spec.RelPath,
		})
		out = append(out, PublishedArtifact{
			Path:      item.spec.RelPath,
			MIME:      item.spec.MIME,
			SizeBytes: item.sizeBytes,
		})
	}
	// Close pinned roots after successful publish; rollback re-opens via canonicalRoot.
	for _, item := range staged {
		_ = item.dirRoot.Close()
	}
	publishedRels := make([]string, len(out))
	for i, a := range out {
		publishedRels[i] = a.Path
	}
	rollback := func() error {
		err := rollbackByRelPaths(canonicalRoot, publishedRels)
		removeEmptyDirsDepthFirst(canonicalRoot, createdDirs)
		return err
	}
	return out, rollback, nil
}

func stageAll(canonicalRoot string, items []ArtifactSpec, limits Limits) ([]stagedItem, []string, error) {
	staged := make([]stagedItem, 0, len(items))
	seenRel := make(map[string]struct{}, len(items))
	var createdDirs []string
	var totalBytes int64
	cleanup := func() {
		for _, s := range staged {
			_ = s.dirRoot.Remove(s.stagedName)
			_ = s.dirRoot.Close()
		}
		removeEmptyDirsDepthFirst(canonicalRoot, createdDirs)
	}

	for _, item := range items {
		segs, err := safefs.ParseSafeRelSegments(item.RelPath, true)
		if err != nil {
			cleanup()
			return nil, nil, errcode.Wrap(errcode.InvalidArtifact, "invalid artifact relative path", err)
		}
		cleanRel := filepath.ToSlash(filepath.Join(segs...))
		if _, dup := seenRel[cleanRel]; dup {
			cleanup()
			return nil, nil, errcode.Newf(errcode.PublishConflict, "duplicate artifact path %q in batch", cleanRel)
		}
		seenRel[cleanRel] = struct{}{}

		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		dirRoot, _, created, err := safefs.OpenPinnedDirTracked(canonicalRoot, parentRel)
		createdDirs = append(createdDirs, created...)
		if err != nil {
			cleanup()
			if errors.Is(err, safefs.ErrDestinationCollision) {
				return nil, nil, errcode.Wrap(errcode.PublishConflict, "destination directory collides with existing file or symlink", err)
			}
			return nil, nil, errcode.Wrap(errcode.ExecFailed, "failed preparing target directory", err)
		}

		//Why: Bound each copy by the remaining MaxTotalBytes budget before writing
		// to disk so a single artifact cannot transiently exceed the total cap.
		copyLimit := limits.MaxArtifactBytes
		if limits.MaxTotalBytes > 0 {
			remaining := limits.MaxTotalBytes - totalBytes
			if remaining <= 0 {
				_ = dirRoot.Close()
				cleanup()
				return nil, nil, errcode.Newf(errcode.InvalidArtifact, "total artifact size exceeds limit %d", limits.MaxTotalBytes)
			}
			if copyLimit <= 0 || remaining < copyLimit {
				copyLimit = remaining
			}
		}
		stagedName, n, err := copyToStagedInRoot(item.SourceRoot, item.SourcePath, dirRoot, copyLimit)
		if err != nil {
			_ = dirRoot.Close()
			cleanup()
			return nil, nil, err
		}
		totalBytes += n
		staged = append(staged, stagedItem{
			spec:       ArtifactSpec{SourcePath: item.SourcePath, RelPath: cleanRel, MIME: item.MIME},
			dirRoot:    dirRoot,
			stagedName: stagedName,
			finalName:  segs[len(segs)-1],
			sizeBytes:  n,
		})
	}
	return staged, createdDirs, nil
}

func copyToStagedInRoot(srcRoot, srcPath string, dirRoot *os.Root, maxBytes int64) (string, int64, error) {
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
		return "", 0, errcode.Wrap(errcode.InvalidArtifact, "source artifact must be a regular non-symlink file", err)
	}
	defer func() { _ = src.Close() }()

	tmpName, tmp, err := createStagedFileInRoot(dirRoot)
	if err != nil {
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed creating staging file", err)
	}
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
		_ = dirRoot.Remove(tmpName)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed staging artifact", copyErr)
	}
	if maxBytes > 0 && n > maxBytes {
		_ = tmp.Close()
		_ = dirRoot.Remove(tmpName)
		return "", 0, errcode.Newf(errcode.InvalidArtifact, "artifact size exceeds limit of %d bytes", maxBytes)
	}
	//Why: Match workspace outbox export permissions (0644) via fd-based Chmod so
	// external OS consumers can read published artifacts without TOCTOU races.
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		_ = dirRoot.Remove(tmpName)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed setting staged artifact mode", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = dirRoot.Remove(tmpName)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed syncing staged artifact", err)
	}
	if err := tmp.Close(); err != nil {
		_ = dirRoot.Remove(tmpName)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed closing staged artifact", err)
	}
	return tmpName, n, nil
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

func rollbackByRelPaths(canonicalRoot string, relPaths []string) error {
	var residual []string
	var firstErr error
	for i := len(relPaths) - 1; i >= 0; i-- {
		segs, err := safefs.ParseSafeRelSegments(relPaths[i], true)
		if err != nil {
			residual = append(residual, relPaths[i])
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		dirRoot, _, err := safefs.OpenPinnedDir(canonicalRoot, parentRel)
		if err != nil {
			residual = append(residual, relPaths[i])
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		remErr := dirRoot.Remove(segs[len(segs)-1])
		_ = dirRoot.Close()
		if remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			residual = append(residual, relPaths[i])
			if firstErr == nil {
				firstErr = remErr
			}
		}
	}
	if firstErr != nil {
		return fmt.Errorf("residual paths %v: %w", residual, firstErr)
	}
	return nil
}

// removeEmptyDirsDepthFirst removes only directories newly created during staging
// in deepest-first order, leaving pre-existing or non-empty directories untouched.
func removeEmptyDirsDepthFirst(canonicalRoot string, createdDirs []string) {
	if len(createdDirs) == 0 {
		return
	}
	root, err := os.OpenRoot(canonicalRoot)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()

	seen := make(map[string]struct{}, len(createdDirs))
	unique := make([]string, 0, len(createdDirs))
	for _, d := range createdDirs {
		if _, ok := seen[d]; !ok && d != "" && d != "." {
			seen[d] = struct{}{}
			unique = append(unique, d)
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		di, dj := strings.Count(unique[i], "/"), strings.Count(unique[j], "/")
		if di != dj {
			return di > dj
		}
		return unique[i] > unique[j]
	})
	for _, rel := range unique {
		_ = root.Remove(filepath.FromSlash(rel))
	}
}
