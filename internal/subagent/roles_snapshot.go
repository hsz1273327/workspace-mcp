package subagent

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// maxSnapshotFiles bounds role-policy snapshot cardinality (var for unit tests).
var maxSnapshotFiles = 20000

// maxSnapshotTotalBytes bounds aggregate in-memory rollback buffer size across all
// captured files in a single WorkspaceSnapshot (var for unit tests).
var maxSnapshotTotalBytes int64 = 128 * 1024 * 1024 // 128 MiB

// maxSkippedDirContentBytes and maxSkippedDirContentFiles bound streaming SHA-256
// hashing of skipped directories (.git/objects, vendor, node_modules, .venv).
// Var for unit tests.
var (
	maxSkippedDirContentBytes int64 = 64 * 1024 * 1024 // 64 MiB streaming content-hash budget per skipped dir
	maxSkippedDirContentFiles       = 20000            // max regular files content-hashed per skipped dir
)

const (
	maxSnapshotFileBytes = 5 * 1024 * 1024 // 5 MiB per file for rollback snapshot
)

var snapshotSkipDirs = map[string]struct{}{
	".git":         {},
	"node_modules": {},
	"vendor":       {},
	".venv":        {},
}

type snapshotEntry struct {
	hash     [32]byte
	mode     fs.FileMode
	data     []byte
	captured bool
}

// WorkspaceSnapshot holds a pre-dispatch baseline of regular files, symlinks,
// and sensitive git metadata (.git/config, .git/hooks/*) under a repository root.
type WorkspaceSnapshot struct {
	repoRoot    string
	files       map[string]snapshotEntry
	symlinks    map[string]string
	dirs        map[string]fs.FileMode
	other       map[string]fs.FileMode
	skippedDirs map[string][32]byte
}

// CaptureWorkspaceSnapshot captures a bounded in-memory baseline of regular files, symlinks,
// directories, non-regular entries, and sensitive .git metadata in repoRoot through an
// fd-pinned os.Root so post-run violations can be rolled back atomically.
func CaptureWorkspaceSnapshot(repoRoot string) (*WorkspaceSnapshot, error) {
	return captureWorkspaceSnapshot(repoRoot, true)
}

func captureWorkspaceSnapshot(repoRoot string, captureData bool) (*WorkspaceSnapshot, error) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repo root for snapshot: %w", err)
	}
	defer func() { _ = root.Close() }()
	safeRoot, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open safe repo root for snapshot: %w", err)
	}
	defer func() { _ = safeRoot.Close() }()

	files := make(map[string]snapshotEntry)
	symlinks := make(map[string]string)
	dirs := make(map[string]fs.FileMode)
	other := make(map[string]fs.FileMode)
	skippedDirs := make(map[string][32]byte)
	var capturedBytes int64
	skippedBudget := &skippedDirBudget{}
	checkCap := func() error {
		if len(files)+len(symlinks)+len(dirs)+len(other) >= maxSnapshotFiles {
			return fmt.Errorf("workspace exceeds role-policy snapshot limit (%d files); refusing to run scoped write enforcement without full coverage", maxSnapshotFiles)
		}
		return nil
	}
	// Capture .git metadata first so security-critical Git files always get priority in maxSnapshotTotalBytes.
	if err := captureGitMetadataSnapshot(root, safeRoot, repoRoot, files, symlinks, dirs, other, skippedDirs, checkCap, captureData, &capturedBytes, skippedBudget); err != nil {
		return nil, err
	}
	if err := walkRootFiles(root, safeRoot, repoRoot, "", files, symlinks, dirs, other, skippedDirs, captureData, &capturedBytes, skippedBudget); err != nil {
		return nil, err
	}
	return &WorkspaceSnapshot{
		repoRoot:    repoRoot,
		files:       files,
		symlinks:    symlinks,
		dirs:        dirs,
		other:       other,
		skippedDirs: skippedDirs,
	}, nil
}

func hashFileInRoot(safeRoot *security.SafeRoot, rel string) ([32]byte, error) {
	var zero [32]byte
	//Why: Snapshot hashing intentionally reads .git/ metadata files as well as workspace files,
	// so DenyGitMetadata stays false while RejectSymlinks and RegularOnly prevent TOCTOU swaps.
	f, err := security.OpenReadOnlyInRoot(safeRoot, rel, security.SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
	})
	if err != nil {
		return zero, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

const snapshotModeMask = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

func normalizeSnapshotMode(m fs.FileMode) fs.FileMode {
	return m & snapshotModeMask
}

func captureRegularFile(safeRoot *security.SafeRoot, rel string, info fs.FileInfo, captureData bool, capturedBytes *int64) (snapshotEntry, error) {
	//Why: Compute remaining budget explicitly and require rem > 0 so a 0-byte stat
	// when capturedBytes == maxSnapshotTotalBytes never passes MaxBytes == 0
	// (unbounded) into security.ReadFileInRoot.
	rem := maxSnapshotTotalBytes - *capturedBytes
	if !captureData || rem <= 0 || info.Size() < 0 || info.Size() > maxSnapshotFileBytes || info.Size() > rem {
		sum, err := hashFileInRoot(safeRoot, rel)
		if err != nil {
			return snapshotEntry{}, fmt.Errorf("hash %q: %w", rel, err)
		}
		return snapshotEntry{hash: sum, mode: normalizeSnapshotMode(info.Mode()), captured: false}, nil
	}
	limit := int64(maxSnapshotFileBytes)
	if rem < limit {
		limit = rem
	}
	data, readErr := security.ReadFileInRoot(safeRoot, rel, security.SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		MaxBytes:       limit,
	})
	if readErr != nil {
		if errors.Is(readErr, security.ErrFileTooLarge) {
			sum, err := hashFileInRoot(safeRoot, rel)
			if err != nil {
				return snapshotEntry{}, fmt.Errorf("hash %q: %w", rel, err)
			}
			return snapshotEntry{hash: sum, mode: normalizeSnapshotMode(info.Mode()), captured: false}, nil
		}
		return snapshotEntry{}, fmt.Errorf("read %q: %w", rel, readErr)
	}
	*capturedBytes += int64(len(data))
	return snapshotEntry{
		hash:     sha256.Sum256(data),
		mode:     normalizeSnapshotMode(info.Mode()),
		data:     data,
		captured: true,
	}, nil
}

func captureGitMetadataSnapshot(root *os.Root, safeRoot *security.SafeRoot, repoRoot string, files map[string]snapshotEntry, symlinks map[string]string, dirs map[string]fs.FileMode, other map[string]fs.FileMode, skippedDirs map[string][32]byte, checkCap func() error, captureData bool, capturedBytes *int64, skippedBudget *skippedDirBudget) error {
	gitInfo, err := root.Lstat(".git")
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat .git for snapshot: %w", err)
	}
	if !gitInfo.IsDir() {
		return nil
	}

	captureSingle := func(rel string) error {
		info, err := root.Lstat(rel)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return fmt.Errorf("stat git metadata %q: %w", rel, err)
		}
		if checkCap != nil {
			if err := checkCap(); err != nil {
				return err
			}
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			target, _ := os.Readlink(filepath.Join(repoRoot, filepath.FromSlash(rel)))
			symlinks[rel] = target
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entry, capErr := captureRegularFile(safeRoot, rel, info, captureData, capturedBytes)
		if capErr != nil {
			return capErr
		}
		files[rel] = entry
		return nil
	}

	// Always capture .git/objects/info/alternates with full rollback content even though
	// .git/objects as a whole is tracked via a bounded tree digest in skippedDirs.
	if err := captureSingle(".git/objects/info/alternates"); err != nil {
		return err
	}

	var walkGitSubtree func(relDir string) error
	walkGitSubtree = func(relDir string) error {
		d, err := root.Open(relDir)
		if err != nil {
			return fmt.Errorf("open git metadata dir %q: %w", relDir, err)
		}
		entries, rdErr := d.ReadDir(-1)
		_ = d.Close()
		if rdErr != nil {
			return fmt.Errorf("read git metadata dir %q: %w", relDir, rdErr)
		}
		for _, e := range entries {
			child := relDir + "/" + e.Name()
			if e.Type()&fs.ModeSymlink != 0 {
				if err := captureSingle(child); err != nil {
					return err
				}
				continue
			}
			if e.IsDir() {
				if child == ".git/objects" {
					if checkCap != nil {
						if err := checkCap(); err != nil {
							return err
						}
					}
					//Why: Record .git/objects' own directory mode in dirs before hashing its
					// subtree so EnforceWritePolicy and emergency recovery detect and revert
					// chmod mutations on .git/objects itself.
					if info, statErr := e.Info(); statErr == nil {
						dirs[child] = normalizeSnapshotMode(info.Mode())
					} else {
						dirs[child] = 0o755
					}
					digest, digestErr := hashSkippedDirTree(root, repoRoot, child, skippedBudget)
					if digestErr != nil {
						return digestErr
					}
					skippedDirs[child] = digest
					continue
				}
				if checkCap != nil {
					if err := checkCap(); err != nil {
						return err
					}
				}
				if info, statErr := e.Info(); statErr == nil {
					dirs[child] = normalizeSnapshotMode(info.Mode())
				} else {
					dirs[child] = 0o755
				}
				if err := walkGitSubtree(child); err != nil {
					return err
				}
				continue
			}
			if !e.Type().IsRegular() {
				if checkCap != nil {
					if err := checkCap(); err != nil {
						return err
					}
				}
				if info, statErr := e.Info(); statErr == nil {
					other[child] = info.Mode()
				} else {
					other[child] = e.Type()
				}
				continue
			}
			if err := captureSingle(child); err != nil {
				return err
			}
		}
		return nil
	}
	return walkGitSubtree(".git")
}

// skippedDirBudget tracks aggregate entry, regular-file, and byte consumption
// across all skipped directories in a single WorkspaceSnapshot capture.
// Why: A per-directory budget that only counts regular files allows unbounded
// directory/symlink fan-out or multiplying the cap across many skipped trees.
type skippedDirBudget struct {
	entries int
	files   int
	bytes   int64
}

func hashSkippedDirTree(root *os.Root, repoRoot, relDir string, budget *skippedDirBudget) ([32]byte, error) {
	return hashSkippedDirTreeWithNestedGit(root, repoRoot, relDir, budget, nil)
}

// hashSkippedDirTreeWithNestedGit hashes a skipped dependency subtree while splitting out
// any nested .git metadata entries into nestedGit so writable globs like vendor/** cannot mask them.
func hashSkippedDirTreeWithNestedGit(root *os.Root, repoRoot, relDir string, budget *skippedDirBudget, nestedGit map[string][32]byte) ([32]byte, error) {
	var zero [32]byte
	if budget == nil {
		budget = &skippedDirBudget{}
	}
	h := sha256.New()

	var walk func(cur string) error
	walk = func(cur string) error {
		d, err := root.Open(cur)
		if err != nil {
			return err
		}
		entries, rdErr := d.ReadDir(-1)
		_ = d.Close()
		if rdErr != nil {
			return rdErr
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name() < entries[j].Name()
		})
		for _, e := range entries {
			budget.entries++
			if budget.entries > maxSkippedDirContentFiles {
				return fmt.Errorf(
					"skipped directory %q exceeds aggregate entry snapshot budget (%d entries); refusing metadata-only verification",
					relDir, maxSkippedDirContentFiles,
				)
			}
			child := cur + "/" + e.Name()
			// .git/objects/info/alternates is tracked individually with full content
			// rollback in snap.files; exclude it from the skipped-dir digest so restoring it doesn't flag .git/objects.
			if child == ".git/objects/info/alternates" {
				continue
			}
			//Why: Never allow a permitted dependency tree (e.g. writable_paths: ["vendor/**"])
			// to absorb edits to nested .git metadata; track nested .git entries separately so
			// EnforceWritePolicy always rejects them via hasGitMetadataSegment.
			if nestedGit != nil && !strings.EqualFold(relDir, ".git/objects") && strings.EqualFold(e.Name(), ".git") {
				if e.Type()&fs.ModeSymlink != 0 {
					target, _ := os.Readlink(filepath.Join(repoRoot, filepath.FromSlash(child)))
					nestedGit[child] = sha256.Sum256([]byte("L:" + target))
					continue
				}
				if e.IsDir() {
					gitDigest, gitErr := hashSkippedDirTreeWithNestedGit(root, repoRoot, child, budget, nil)
					if gitErr != nil {
						return gitErr
					}
					nestedGit[child] = gitDigest
					continue
				}
				gitH := sha256.New()
				_, _ = fmt.Fprintf(gitH, "%s\x00%s\x00", child, e.Type().String())
				if info, statErr := e.Info(); statErr == nil {
					_, _ = fmt.Fprintf(gitH, "F:%o:%d:%d\x00", info.Mode(), info.Size(), info.ModTime().UnixNano())
					if info.Mode().IsRegular() {
						if budget.files >= maxSkippedDirContentFiles || budget.bytes+info.Size() > maxSkippedDirContentBytes {
							return fmt.Errorf(
								"skipped directory %q exceeds content-hash snapshot budget (%d files / %d bytes); refusing metadata-only verification",
								relDir, maxSkippedDirContentFiles, maxSkippedDirContentBytes,
							)
						}
						f, openErr := root.Open(child)
						if openErr != nil {
							return fmt.Errorf("hash skipped file %q: %w", child, openErr)
						}
						n, copyErr := io.Copy(gitH, io.LimitReader(f, info.Size()+1))
						_ = f.Close()
						if copyErr != nil {
							return fmt.Errorf("read skipped file %q: %w", child, copyErr)
						}
						if n > info.Size() || budget.bytes+n > maxSkippedDirContentBytes {
							return fmt.Errorf("skipped file %q exceeded expected size/budget during hashing", child)
						}
						budget.bytes += n
						budget.files++
					}
				}
				var gitSum [32]byte
				copy(gitSum[:], gitH.Sum(nil))
				nestedGit[child] = gitSum
				continue
			}
			_, _ = fmt.Fprintf(h, "%s\x00%s\x00", child, e.Type().String())
			if e.Type()&fs.ModeSymlink != 0 {
				target, _ := os.Readlink(filepath.Join(repoRoot, filepath.FromSlash(child)))
				_, _ = fmt.Fprintf(h, "L:%s\x00", target)
				continue
			}
			info, statErr := e.Info()
			if statErr != nil {
				continue
			}
			if e.IsDir() {
				_, _ = fmt.Fprintf(h, "D:%o\x00", normalizeSnapshotMode(info.Mode()))
				if err := walk(child); err != nil {
					return err
				}
				continue
			}
			_, _ = fmt.Fprintf(h, "F:%o:%d:%d\x00", info.Mode(), info.Size(), info.ModTime().UnixNano())
			if info.Mode().IsRegular() {
				// Why: Never silently downgrade skipped-dir integrity verification to metadata-only
				// (mode/size/mtime), because when direct-mode Landlock falls back to repoRoot for
				// wildcard globs, a same-size/same-mtime rewrite could bypass EnforceWritePolicy.
				if budget.files >= maxSkippedDirContentFiles || budget.bytes+info.Size() > maxSkippedDirContentBytes {
					return fmt.Errorf(
						"skipped directory %q exceeds content-hash snapshot budget (%d files / %d bytes); refusing metadata-only verification",
						relDir, maxSkippedDirContentFiles, maxSkippedDirContentBytes,
					)
				}
				f, openErr := root.Open(child)
				if openErr != nil {
					return fmt.Errorf("hash skipped file %q: %w", child, openErr)
				}
				n, copyErr := io.Copy(h, io.LimitReader(f, info.Size()+1))
				_ = f.Close()
				if copyErr != nil {
					return fmt.Errorf("read skipped file %q: %w", child, copyErr)
				}
				if n > info.Size() || budget.bytes+n > maxSkippedDirContentBytes {
					return fmt.Errorf("skipped file %q exceeded expected size/budget during hashing", child)
				}
				budget.bytes += n
				budget.files++
			}
		}
		return nil
	}
	if err := walk(relDir); err != nil {
		return zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

func walkRootFiles(root *os.Root, safeRoot *security.SafeRoot, repoRoot, relDir string, out map[string]snapshotEntry, symlinks map[string]string, dirs map[string]fs.FileMode, other map[string]fs.FileMode, skippedDirs map[string][32]byte, captureData bool, capturedBytes *int64, skippedBudget *skippedDirBudget) error {
	var entries []fs.DirEntry
	var err error
	if relDir == "" {
		f, openErr := root.Open(".")
		if openErr != nil {
			return openErr
		}
		entries, err = f.ReadDir(-1)
		_ = f.Close()
	} else {
		f, openErr := root.Open(relDir)
		if openErr != nil {
			return openErr
		}
		entries, err = f.ReadDir(-1)
		_ = f.Close()
	}
	if err != nil {
		return err
	}

	for _, entry := range entries {
		name := entry.Name()
		if len(out)+len(symlinks)+len(dirs)+len(other) >= maxSnapshotFiles {
			return fmt.Errorf("workspace exceeds role-policy snapshot limit (%d files); refusing to run scoped write enforcement without full coverage", maxSnapshotFiles)
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			target, _ := os.Readlink(filepath.Join(repoRoot, filepath.FromSlash(rel)))
			symlinks[rel] = target
			continue
		}
		if entry.IsDir() {
			if info, statErr := entry.Info(); statErr == nil {
				dirs[rel] = normalizeSnapshotMode(info.Mode())
			} else {
				dirs[rel] = 0o755
			}
			if _, skip := snapshotSkipDirs[strings.ToLower(name)]; skip {
				if strings.EqualFold(rel, ".git") {
					continue
				}
				digest, digestErr := hashSkippedDirTreeWithNestedGit(root, repoRoot, rel, skippedBudget, skippedDirs)
				if digestErr != nil {
					return digestErr
				}
				skippedDirs[rel] = digest
				continue
			}
			if err := walkRootFiles(root, safeRoot, repoRoot, rel, out, symlinks, dirs, other, skippedDirs, captureData, capturedBytes, skippedBudget); err != nil {
				return err
			}
			continue
		}
		if !entry.Type().IsRegular() {
			if info, statErr := entry.Info(); statErr == nil {
				other[rel] = info.Mode()
			} else {
				other[rel] = entry.Type()
			}
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil {
			return fmt.Errorf("stat %q: %w", rel, statErr)
		}
		snapEntry, capErr := captureRegularFile(safeRoot, rel, info, captureData, capturedBytes)
		if capErr != nil {
			return capErr
		}
		out[rel] = snapEntry
	}
	return nil
}

func restoreFileInRoot(root *os.Root, relPath string, data []byte, perm fs.FileMode) error {
	if perm == 0 {
		perm = 0o644
	}
	dir := path.Dir(relPath)
	if dir != "" && dir != "." {
		cur := ""
		for _, seg := range strings.Split(dir, "/") {
			if cur == "" {
				cur = seg
			} else {
				cur = cur + "/" + seg
			}
			_ = root.Mkdir(cur, 0o755)
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := ".workspace-mcp-rb-" + hex.EncodeToString(rnd[:]) + ".tmp"
	tmpRel := tmpName
	if dir != "" && dir != "." {
		tmpRel = dir + "/" + tmpName
	}
	f, err := root.OpenFile(tmpRel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm.Perm())
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpRel)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	if err := root.Chmod(tmpRel, perm); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	// If a rogue subagent replaced a protected file with a directory, remove that directory
	// inside the fd-pinned os.Root before atomically renaming the restored file into place.
	if info, lerr := root.Lstat(relPath); lerr == nil && info.IsDir() {
		if rmDirErr := removeDirTreeInRoot(root, relPath); rmDirErr != nil {
			_ = root.Remove(tmpRel)
			return rmDirErr
		}
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		_ = root.Remove(tmpRel)
		return err
	}
	return nil
}

func removeDirTreeInRoot(root *os.Root, relDir string) error {
	f, err := root.Open(relDir)
	if err != nil {
		return err
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return readErr
	}
	for _, entry := range entries {
		child := relDir + "/" + entry.Name()
		if entry.IsDir() && entry.Type()&fs.ModeSymlink == 0 {
			if err := removeDirTreeInRoot(root, child); err != nil {
				return err
			}
		} else {
			if err := root.Remove(child); err != nil {
				return err
			}
		}
	}
	return root.Remove(relDir)
}
