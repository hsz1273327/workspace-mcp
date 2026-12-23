package subagent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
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

// maxSnapshotHashFileBytes and maxSnapshotHashTotalBytes bound streaming SHA-256
// hashing of regular files during CaptureWorkspaceSnapshot / EnforceWritePolicy so
// oversized or sparse files cannot stall subagent completion or shutdown drain.
// Var for unit tests.
var (
	maxSnapshotHashFileBytes  int64 = 64 * 1024 * 1024  // 64 MiB per regular file
	maxSnapshotHashTotalBytes int64 = 256 * 1024 * 1024 // 256 MiB aggregate streaming hash budget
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
	rootMode    fs.FileMode
	rootModeSet bool
	rootInfo    fs.FileInfo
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
	//Why: Pin repoRoot via OpenSafeOSRoot (O_NOFOLLOW + inode verification) to prevent root symlink swap TOCTOU.
	root, err := security.OpenSafeOSRoot(repoRoot)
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
	var hashedBytes int64
	skippedBudget := &skippedDirBudget{}
	checkCap := func() error {
		if len(files)+len(symlinks)+len(dirs)+len(other) >= maxSnapshotFiles {
			return fmt.Errorf("workspace exceeds role-policy snapshot limit (%d files); refusing to run scoped write enforcement without full coverage", maxSnapshotFiles)
		}
		return nil
	}
	// Capture .git metadata first so security-critical Git files always get priority in maxSnapshotTotalBytes.
	if err := captureGitMetadataSnapshot(root, safeRoot, repoRoot, files, symlinks, dirs, other, skippedDirs, checkCap, captureData, &capturedBytes, &hashedBytes, skippedBudget); err != nil {
		return nil, err
	}
	if err := walkRootFiles(root, safeRoot, repoRoot, "", files, symlinks, dirs, other, skippedDirs, captureData, &capturedBytes, &hashedBytes, skippedBudget); err != nil {
		return nil, err
	}
	//Why: Capture the repository root directory's own mode via the pinned os.Root
	// handle so chmod mutations on repoRoot itself cannot bypass write-policy auditing.
	var rootMode fs.FileMode
	rootFile, rootOpenErr := root.Open(".")
	if rootOpenErr != nil {
		return nil, fmt.Errorf("open repo root dir for mode snapshot: %w", rootOpenErr)
	}
	rootStat, rootStatErr := rootFile.Stat()
	_ = rootFile.Close()
	if rootStatErr != nil {
		return nil, fmt.Errorf("stat repo root dir for mode snapshot: %w", rootStatErr)
	}
	rootMode = normalizeSnapshotMode(rootStat.Mode())
	return &WorkspaceSnapshot{
		repoRoot:    repoRoot,
		rootMode:    rootMode,
		rootModeSet: true,
		rootInfo:    rootStat,
		files:       files,
		symlinks:    symlinks,
		dirs:        dirs,
		other:       other,
		skippedDirs: skippedDirs,
	}, nil
}

func hashFileInRoot(safeRoot *security.SafeRoot, rel string, hashedBytes *int64) ([32]byte, error) {
	var zero [32]byte
	//Why: Bound both per-file and aggregate streaming hash bytes so oversized or sparse
	// regular files cannot stall dispatch_subagent completion or the 30s shutdown drain.
	remTotal := maxSnapshotHashTotalBytes
	if hashedBytes != nil {
		remTotal -= *hashedBytes
	}
	if remTotal <= 0 {
		return zero, fmt.Errorf("workspace exceeds role-policy snapshot hash budget (%d bytes); refusing unbounded hashing for %q", maxSnapshotHashTotalBytes, rel)
	}
	limit := maxSnapshotHashFileBytes
	if remTotal < limit {
		limit = remTotal
	}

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
	if st, serr := f.Stat(); serr == nil && st.Size() > limit {
		if st.Size() > maxSnapshotHashFileBytes {
			return zero, fmt.Errorf("file %q exceeds role-policy snapshot hash limit (%d bytes); refusing unbounded hashing", rel, maxSnapshotHashFileBytes)
		}
		return zero, fmt.Errorf("workspace exceeds role-policy snapshot hash budget (%d bytes) while hashing %q; refusing unbounded hashing", maxSnapshotHashTotalBytes, rel)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, limit+1))
	if err != nil {
		return zero, err
	}
	if n > limit {
		if n > maxSnapshotHashFileBytes {
			return zero, fmt.Errorf("file %q exceeds role-policy snapshot hash limit (%d bytes); refusing unbounded hashing", rel, maxSnapshotHashFileBytes)
		}
		return zero, fmt.Errorf("workspace exceeds role-policy snapshot hash budget (%d bytes) while hashing %q; refusing unbounded hashing", maxSnapshotHashTotalBytes, rel)
	}
	if hashedBytes != nil {
		*hashedBytes += n
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

const snapshotModeMask = fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky

func normalizeSnapshotMode(m fs.FileMode) fs.FileMode {
	return m & snapshotModeMask
}

func captureRegularFile(safeRoot *security.SafeRoot, rel string, info fs.FileInfo, captureData bool, capturedBytes, hashedBytes *int64) (snapshotEntry, error) {
	if info.Size() > maxSnapshotHashFileBytes {
		return snapshotEntry{}, fmt.Errorf("file %q exceeds role-policy snapshot hash limit (%d bytes); refusing unbounded hashing", rel, maxSnapshotHashFileBytes)
	}
	if hashedBytes != nil && info.Size() >= 0 && *hashedBytes+info.Size() > maxSnapshotHashTotalBytes {
		return snapshotEntry{}, fmt.Errorf("workspace exceeds role-policy snapshot hash budget (%d bytes) while hashing %q; refusing unbounded hashing", maxSnapshotHashTotalBytes, rel)
	}
	//Why: Compute remaining budget explicitly and require rem > 0 so a 0-byte stat
	// when capturedBytes == maxSnapshotTotalBytes never passes MaxBytes == 0
	// (unbounded) into security.ReadFileInRoot.
	rem := maxSnapshotTotalBytes - *capturedBytes
	if !captureData || rem <= 0 || info.Size() < 0 || info.Size() > maxSnapshotFileBytes || info.Size() > rem {
		sum, err := hashFileInRoot(safeRoot, rel, hashedBytes)
		if err != nil {
			return snapshotEntry{}, fmt.Errorf("hash %q: %w", rel, err)
		}
		return snapshotEntry{hash: sum, mode: normalizeSnapshotMode(info.Mode()), captured: false}, nil
	}
	limit := int64(maxSnapshotFileBytes)
	if rem < limit {
		limit = rem
	}
	if hashedBytes != nil {
		remHash := maxSnapshotHashTotalBytes - *hashedBytes
		if remHash < limit {
			limit = remHash
		}
	}
	if limit <= 0 {
		//Why: Never pass MaxBytes <= 0 (unbounded) into security.ReadFileInRoot; fail closed
		// when the aggregate hash budget is exhausted even for 0-byte stat entries.
		return snapshotEntry{}, fmt.Errorf("workspace exceeds role-policy snapshot hash budget (%d bytes) while hashing %q; refusing unbounded hashing", maxSnapshotHashTotalBytes, rel)
	}
	data, readErr := security.ReadFileInRoot(safeRoot, rel, security.SafeOpenOptions{
		RejectSymlinks: true,
		RegularOnly:    true,
		MaxBytes:       limit,
	})
	if readErr != nil {
		if errors.Is(readErr, security.ErrFileTooLarge) {
			sum, err := hashFileInRoot(safeRoot, rel, hashedBytes)
			if err != nil {
				return snapshotEntry{}, fmt.Errorf("hash %q: %w", rel, err)
			}
			return snapshotEntry{hash: sum, mode: normalizeSnapshotMode(info.Mode()), captured: false}, nil
		}
		return snapshotEntry{}, fmt.Errorf("read %q: %w", rel, readErr)
	}
	*capturedBytes += int64(len(data))
	if hashedBytes != nil {
		*hashedBytes += int64(len(data))
	}
	return snapshotEntry{
		hash:     sha256.Sum256(data),
		mode:     normalizeSnapshotMode(info.Mode()),
		data:     data,
		captured: true,
	}, nil
}

func captureGitMetadataSnapshot(root *os.Root, safeRoot *security.SafeRoot, repoRoot string, files map[string]snapshotEntry, symlinks map[string]string, dirs map[string]fs.FileMode, other map[string]fs.FileMode, skippedDirs map[string][32]byte, checkCap func() error, captureData bool, capturedBytes, hashedBytes *int64, skippedBudget *skippedDirBudget) error {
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
			target, _ := root.Readlink(rel)
			symlinks[rel] = target
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entry, capErr := captureRegularFile(safeRoot, rel, info, captureData, capturedBytes, hashedBytes)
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
					target, _ := root.Readlink(child)
					nestedGit[child] = sha256.Sum256([]byte("L:" + target))
					continue
				}
				if e.IsDir() {
					info, statErr := e.Info()
					if statErr != nil {
						return fmt.Errorf("stat nested git dir %q: %w", child, statErr)
					}
					gitDigest, gitErr := hashSkippedDirTreeWithNestedGit(root, repoRoot, child, budget, nil)
					if gitErr != nil {
						return gitErr
					}
					//Why: Include the nested .git directory's own type and normalized mode in its
					// digest so chmod mutations on vendor/.git itself cannot bypass EnforceWritePolicy.
					gitH := sha256.New()
					_, _ = fmt.Fprintf(gitH, "%s\x00%s\x00D:%o\x00", child, e.Type().String(), normalizeSnapshotMode(info.Mode()))
					gitH.Write(gitDigest[:])
					var combined [32]byte
					copy(combined[:], gitH.Sum(nil))
					nestedGit[child] = combined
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
				target, _ := root.Readlink(child)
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

func walkRootFiles(root *os.Root, safeRoot *security.SafeRoot, repoRoot, relDir string, out map[string]snapshotEntry, symlinks map[string]string, dirs map[string]fs.FileMode, other map[string]fs.FileMode, skippedDirs map[string][32]byte, captureData bool, capturedBytes, hashedBytes *int64, skippedBudget *skippedDirBudget) error {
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
	//Why: os.File.ReadDir returns unsorted filesystem directory order (unlike os.ReadDir).
	// Sorting by entry name ensures deterministic snapshot traversal and hash-budget accounting
	// across filesystems (e.g. ext4/overlayfs on Linux CI runners vs local hosts).
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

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
			target, _ := root.Readlink(rel)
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
				//Why: captureGitMetadataSnapshot only captures exact root ".git"; case variants (e.g. ".GIT") must be hashed in skippedDirs.
				if rel == ".git" {
					continue
				}
				digest, digestErr := hashSkippedDirTreeWithNestedGit(root, repoRoot, rel, skippedBudget, skippedDirs)
				if digestErr != nil {
					return digestErr
				}
				skippedDirs[rel] = digest
				continue
			}
			if err := walkRootFiles(root, safeRoot, repoRoot, rel, out, symlinks, dirs, other, skippedDirs, captureData, capturedBytes, hashedBytes, skippedBudget); err != nil {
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
		snapEntry, capErr := captureRegularFile(safeRoot, rel, info, captureData, capturedBytes, hashedBytes)
		if capErr != nil {
			return capErr
		}
		out[rel] = snapEntry
	}
	return nil
}
