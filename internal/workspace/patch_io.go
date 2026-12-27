package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func readRegularFileFromRoot(safeRoot *security.SafeRoot, relPath string) ([]byte, fs.FileMode, error) {
	//Why: OpenReadOnlyInRoot walks each path segment with O_NOFOLLOW and denies .git metadata,
	// eliminating the Lstat-to-Open TOCTOU symlink-swap window in os.Root.Open.
	f, err := security.OpenReadOnlyInRoot(safeRoot, relPath, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("open %q: %w", relPath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("stat %q: %w", relPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, 0, newPatchPolicyErrorf("path %q is not a regular file", relPath)
	}
	if info.Size() > MaxPatchFileBytes {
		return nil, 0, newPatchInvalidInputErrorf("file %q size %d bytes exceeds maximum %d bytes", relPath, info.Size(), MaxPatchFileBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxPatchFileBytes+1))
	if err != nil {
		return nil, 0, fmt.Errorf("read %q: %w", relPath, err)
	}
	if len(data) > MaxPatchFileBytes {
		return nil, 0, newPatchInvalidInputErrorf("file %q exceeds maximum %d bytes", relPath, MaxPatchFileBytes)
	}
	return data, info.Mode().Perm(), nil
}

// rejectSymlinksInChain checks every existing path component (parents and target)
// via root.Lstat so neither symlinks nor dangling symlinks can be traversed or overwritten.
func rejectSymlinksInChain(root *os.Root, relPath string) error {
	parts := strings.Split(relPath, "/")
	cur := ""
	for i, seg := range parts {
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return newPatchPolicyErrorf("refusing to traverse or modify symlink %q", cur)
		}
		if i < len(parts)-1 && !info.IsDir() {
			return newPatchPolicyErrorf("parent path %q is not a directory", cur)
		}
	}
	return nil
}

func commitStagedPatches(root *os.Root, staged []stagedFilePatch) error {
	applied := make([]stagedFilePatch, 0, len(staged))
	var createdDirs []string

	//Why: Surface every rollback error alongside the original apply failure so callers know
	// if a failed patch could not be fully rolled back.
	rollback := func() error {
		var rbErrs []error
		for i := len(applied) - 1; i >= 0; i-- {
			st := applied[i]
			switch st.op {
			case patchOpCreate:
				if err := removeRegularInParentRoot(root, st.relPath); err != nil {
					rbErrs = append(rbErrs, fmt.Errorf("rollback remove %q: %w", st.relPath, err))
				}
			case patchOpModify, patchOpDelete:
				parentRoot, _, owned, err := openNoSymlinkParentRootTracked(root, path.Dir(st.relPath), true)
				if err != nil {
					rbErrs = append(rbErrs, fmt.Errorf("rollback open parent %q: %w", st.relPath, err))
					continue
				}
				if err := writeAtomicInParentRoot(parentRoot, path.Base(st.relPath), st.origBytes, st.origMode, false); err != nil {
					rbErrs = append(rbErrs, fmt.Errorf("rollback restore %q: %w", st.relPath, err))
				}
				if owned {
					_ = parentRoot.Close()
				}
			}
		}
		for i := len(createdDirs) - 1; i >= 0; i-- {
			dirRel := createdDirs[i]
			parentRoot, _, owned, err := openNoSymlinkParentRootTracked(root, path.Dir(dirRel), false)
			if err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("rollback open created dir parent %q: %w", dirRel, err))
				continue
			}
			if err := parentRoot.Remove(path.Base(dirRel)); err != nil {
				rbErrs = append(rbErrs, fmt.Errorf("rollback remove dir %q: %w", dirRel, err))
			}
			if owned {
				_ = parentRoot.Close()
			}
		}
		return errors.Join(rbErrs...)
	}

	failWithRollback := func(cause error) error {
		if rbErr := rollback(); rbErr != nil {
			return errors.Join(cause, fmt.Errorf("patch rollback incomplete: %w", rbErr))
		}
		return cause
	}

	for _, st := range staged {
		switch st.op {
		case patchOpCreate:
			parentRoot, dirs, owned, err := openNoSymlinkParentRootTracked(root, path.Dir(st.relPath), true)
			createdDirs = append(createdDirs, dirs...)
			if err != nil {
				return failWithRollback(fmt.Errorf("create parent directories for %q: %w", st.relPath, err))
			}
			writeErr := writeAtomicInParentRoot(parentRoot, path.Base(st.relPath), st.newBytes, st.origMode, true)
			if owned {
				_ = parentRoot.Close()
			}
			if writeErr != nil {
				return failWithRollback(fmt.Errorf("write %q: %w", st.relPath, writeErr))
			}
		case patchOpModify:
			parentRoot, _, owned, err := openNoSymlinkParentRootTracked(root, path.Dir(st.relPath), false)
			if err != nil {
				return failWithRollback(fmt.Errorf("open parent directory for %q: %w", st.relPath, err))
			}
			writeErr := writeAtomicInParentRoot(parentRoot, path.Base(st.relPath), st.newBytes, st.origMode, false)
			if owned {
				_ = parentRoot.Close()
			}
			if writeErr != nil {
				return failWithRollback(fmt.Errorf("write %q: %w", st.relPath, writeErr))
			}
		case patchOpDelete:
			if err := removeRegularInParentRoot(root, st.relPath); err != nil {
				return failWithRollback(fmt.Errorf("delete %q: %w", st.relPath, err))
			}
		}
		applied = append(applied, st)
	}
	return nil
}

// openNoSymlinkParentRootTracked walks dir segment-by-segment from root, pinning each directory
// fd via OpenRoot + os.SameFile inode verification so a concurrent symlink swap on any parent
// directory cannot redirect writes, renames, or deletes (including into .git metadata).
func openNoSymlinkParentRootTracked(root *os.Root, dir string, createMissing bool) (*os.Root, []string, bool, error) {
	if dir == "" || dir == "." {
		return root, nil, false, nil
	}
	parts := strings.Split(dir, "/")
	var created []string
	curRoot := root
	curOwned := false
	curRel := ""
	closeCur := func() {
		if curOwned && curRoot != nil {
			_ = curRoot.Close()
		}
	}
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if security.HasGitMetadataSegment(seg) {
			closeCur()
			return nil, created, false, newPatchPolicyErrorf("refusing to traverse .git metadata segment %q", seg)
		}
		if curRel == "" {
			curRel = seg
		} else {
			curRel = curRel + "/" + seg
		}
		linfo, err := curRoot.Lstat(seg)
		if errors.Is(err, fs.ErrNotExist) {
			if !createMissing {
				closeCur()
				return nil, created, false, fmt.Errorf("stat %q: %w", curRel, err)
			}
			if mkErr := curRoot.Mkdir(seg, 0o755); mkErr != nil {
				closeCur()
				return nil, created, false, mkErr
			}
			created = append(created, curRel)
			linfo, err = curRoot.Lstat(seg)
		}
		if err != nil {
			closeCur()
			return nil, created, false, err
		}
		if linfo.Mode()&fs.ModeSymlink != 0 {
			closeCur()
			return nil, created, false, newPatchPolicyErrorf("refusing to traverse symlink directory %q", curRel)
		}
		if !linfo.IsDir() {
			closeCur()
			return nil, created, false, newPatchPolicyErrorf("path %q exists and is not a directory", curRel)
		}
		nextRoot, err := curRoot.OpenRoot(seg)
		if err != nil {
			closeCur()
			return nil, created, false, err
		}
		finfo, err := nextRoot.Stat(".")
		if err != nil || !os.SameFile(linfo, finfo) {
			_ = nextRoot.Close()
			closeCur()
			if err != nil {
				return nil, created, false, err
			}
			return nil, created, false, newPatchPolicyErrorf("detected concurrent symlink swap on directory %q", curRel)
		}
		closeCur()
		curRoot = nextRoot
		curOwned = true
	}
	return curRoot, created, curOwned, nil
}

func removeRegularInParentRoot(root *os.Root, relPath string) error {
	parentRoot, _, owned, err := openNoSymlinkParentRootTracked(root, path.Dir(relPath), false)
	if err != nil {
		return err
	}
	if owned {
		defer func() { _ = parentRoot.Close() }()
	}
	baseName := path.Base(relPath)
	if security.HasGitMetadataSegment(baseName) {
		return newPatchPolicyErrorf("refusing to delete .git metadata entry %q", relPath)
	}
	info, err := parentRoot.Lstat(baseName)
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return newPatchPolicyErrorf("refusing to delete symlink %q", relPath)
	}
	if !info.Mode().IsRegular() {
		return newPatchPolicyErrorf("refusing to delete non-regular path %q", relPath)
	}
	return parentRoot.Remove(baseName)
}

func writeAtomicInParentRoot(parentRoot *os.Root, baseName string, data []byte, perm fs.FileMode, createOnly bool) error {
	if security.HasGitMetadataSegment(baseName) {
		return newPatchPolicyErrorf("refusing to write .git metadata entry %q", baseName)
	}
	if perm == 0 {
		perm = 0o644
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return fmt.Errorf("generate temp suffix: %w", err)
	}
	tmpName := ".workspace-mcp-patch-" + hex.EncodeToString(rnd[:]) + ".tmp"

	f, err := parentRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = parentRoot.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := parentRoot.Chmod(tmpName, perm); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if createOnly {
		//Why: parentRoot.Link fails atomically with EEXIST if baseName was concurrently
		// created as a file or symlink, avoiding silent replacement on create patches.
		if err := parentRoot.Link(tmpName, baseName); err != nil {
			return fmt.Errorf("link new file %q into place: %w", baseName, err)
		}
		//Why: Only disarm deferred cleanup when immediate unlink succeeds so a transient
		// remove error still gets one retry in defer instead of leaking tmpName.
		if parentRoot.Remove(tmpName) == nil {
			cleanupTmp = false
		}
		return nil
	}
	if info, err := parentRoot.Lstat(baseName); err == nil {
		if info.Mode()&fs.ModeSymlink != 0 {
			return newPatchPolicyErrorf("refusing to overwrite symlink %q", baseName)
		}
		if !info.Mode().IsRegular() {
			return newPatchPolicyErrorf("refusing to overwrite non-regular path %q", baseName)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("lstat %q: %w", baseName, err)
	}
	if err := parentRoot.Rename(tmpName, baseName); err != nil {
		return fmt.Errorf("rename temp file into place: %w", err)
	}
	cleanupTmp = false
	return nil
}
