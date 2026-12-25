package publish

import (
	"errors"
	"fmt"
	"io"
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
type ArtifactSpec struct {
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
	stagedPath string
	finalPath  string
	sizeBytes  int64
}

// StageAndPublish copies items onto the destination filesystem (handling
// cross-device staging), checks metadata conflicts before moving, atomically
// publishes without overwrite via safefs.RenameNoOverwrite, and rolls back
// already-moved files on mid-batch failure.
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

	staged, err := stageAll(canonicalRoot, items, limits)
	if err != nil {
		return nil, nil, err
	}
	cleanupStaged := func() {
		for _, item := range staged {
			_ = os.Remove(item.stagedPath)
		}
	}

	// Pre-publish metadata conflict check before moving any file to its final name.
	for _, item := range staged {
		if _, statErr := os.Lstat(item.finalPath); statErr == nil {
			cleanupStaged()
			return nil, nil, errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", item.spec.RelPath)
		} else if !errors.Is(statErr, os.ErrNotExist) {
			cleanupStaged()
			return nil, nil, errcode.Wrap(errcode.ExecFailed, "failed checking destination path", statErr)
		}
	}

	moved := make([]string, 0, len(staged))
	out := make([]PublishedArtifact, 0, len(staged))
	for _, item := range staged {
		if err := safefs.RenameNoOverwrite(item.stagedPath, item.finalPath); err != nil {
			rollbackErr := removePaths(moved)
			cleanupStaged()
			if errors.Is(err, safefs.ErrAlreadyExists) {
				if rollbackErr != nil {
					return nil, nil, errcode.Wrap(errcode.PublishConflict, fmt.Sprintf("destination %q already exists (rollback warning: %v)", item.spec.RelPath, rollbackErr), err)
				}
				return nil, nil, errcode.Newf(errcode.PublishConflict, "destination artifact %q already exists", item.spec.RelPath)
			}
			return nil, nil, errcode.Wrap(errcode.ExecFailed, "failed atomic artifact publish", err)
		}
		moved = append(moved, item.finalPath)
		out = append(out, PublishedArtifact{
			Path:      item.spec.RelPath,
			MIME:      item.spec.MIME,
			SizeBytes: item.sizeBytes,
		})
	}
	rollback := func() error {
		return removePaths(moved)
	}
	return out, rollback, nil
}

func stageAll(canonicalRoot string, items []ArtifactSpec, limits Limits) ([]stagedItem, error) {
	staged := make([]stagedItem, 0, len(items))
	seenRel := make(map[string]struct{}, len(items))
	var totalBytes int64
	cleanup := func() {
		for _, s := range staged {
			_ = os.Remove(s.stagedPath)
		}
	}

	for _, item := range items {
		segs, err := safefs.ParseSafeRelSegments(item.RelPath, true)
		if err != nil {
			cleanup()
			return nil, errcode.Wrap(errcode.InvalidArtifact, "invalid artifact relative path", err)
		}
		cleanRel := filepath.ToSlash(filepath.Join(segs...))
		if _, dup := seenRel[cleanRel]; dup {
			cleanup()
			return nil, errcode.Newf(errcode.PublishConflict, "duplicate artifact path %q in batch", cleanRel)
		}
		seenRel[cleanRel] = struct{}{}

		parentRel := ""
		if len(segs) > 1 {
			parentRel = filepath.Join(segs[:len(segs)-1]...)
		}
		targetDir, err := safefs.EnsureDirNoSymlink(canonicalRoot, parentRel)
		if err != nil {
			cleanup()
			return nil, errcode.Wrap(errcode.InvalidArtifact, "failed preparing target directory", err)
		}

		stagedPath, n, err := copyToStagedTemp(item.SourcePath, targetDir, limits.MaxArtifactBytes)
		if err != nil {
			cleanup()
			return nil, err
		}
		totalBytes += n
		if limits.MaxTotalBytes > 0 && totalBytes > limits.MaxTotalBytes {
			_ = os.Remove(stagedPath)
			cleanup()
			return nil, errcode.Newf(errcode.InvalidArtifact, "total artifact size %d exceeds limit %d", totalBytes, limits.MaxTotalBytes)
		}
		staged = append(staged, stagedItem{
			spec:       ArtifactSpec{SourcePath: item.SourcePath, RelPath: cleanRel, MIME: item.MIME},
			stagedPath: stagedPath,
			finalPath:  filepath.Join(targetDir, segs[len(segs)-1]),
			sizeBytes:  n,
		})
	}
	return staged, nil
}

func copyToStagedTemp(srcPath, targetDir string, maxBytes int64) (string, int64, error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return "", 0, errcode.Wrap(errcode.InvalidArtifact, "failed opening source artifact", err)
	}
	defer func() { _ = src.Close() }()

	tmp, err := os.CreateTemp(targetDir, ".workspace-mcp-stage-*")
	if err != nil {
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed creating staging file", err)
	}
	tmpPath := tmp.Name()
	var r io.Reader = src
	if maxBytes > 0 {
		r = io.LimitReader(src, maxBytes+1)
	}
	n, copyErr := io.Copy(tmp, r)
	if copyErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed staging artifact", copyErr)
	}
	if maxBytes > 0 && n > maxBytes {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", 0, errcode.Newf(errcode.InvalidArtifact, "artifact size exceeds limit of %d bytes", maxBytes)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed syncing staged artifact", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", 0, errcode.Wrap(errcode.ExecFailed, "failed closing staged artifact", err)
	}
	return tmpPath, n, nil
}

func removePaths(paths []string) error {
	var firstErr error
	for i := len(paths) - 1; i >= 0; i-- {
		if err := os.Remove(paths[i]); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
