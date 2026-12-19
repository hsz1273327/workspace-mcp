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
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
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

// IssueRunSpec is a decoupled single-issue execution specification reserved for
// interactive role runs (v0.5.0) and future unattended orchestration (v0.6.0 #131).
type IssueRunSpec struct {
	QueueID       string        `json:"queue_id,omitempty"`
	Project       string        `json:"project"`
	WorkDir       string        `json:"work_dir"`
	Role          string        `json:"role,omitempty"`
	IssueNumber   int           `json:"issue_number,omitempty"`
	Prompt        string        `json:"prompt"`
	WritablePaths []string      `json:"writable_paths,omitempty"`
	ExecMode      string        `json:"exec_mode,omitempty"`
	Timeout       time.Duration `json:"timeout,omitempty"`
}

// IssueRunResult captures the structured terminal state of a role-scoped subagent run.
type IssueRunResult struct {
	QueueID         string   `json:"queue_id,omitempty"`
	TaskID          string   `json:"task_id"`
	Role            string   `json:"role,omitempty"`
	Status          string   `json:"status"`
	ExitCode        int      `json:"exit_code"`
	PolicyViolation bool     `json:"policy_violation"`
	ViolatedPaths   []string `json:"violated_paths,omitempty"`
	RolledBackPaths []string `json:"rolled_back_paths,omitempty"`
	AllowedPaths    []string `json:"allowed_paths,omitempty"`
	Summary         string   `json:"summary,omitempty"`
}

// ResolvedRolePolicy holds the effective routing and write-boundary policy for a dispatch run.
type ResolvedRolePolicy struct {
	RoleName      string
	Model         string
	Provider      string
	ExtraArgs     []string
	ExecMode      string
	WritablePaths []string
	DeniedPaths   []string
	SystemPrompt  string
	Timeout       time.Duration
	EnforceScope  bool
}

// ResolveRolePolicy resolves the effective role configuration and validates any caller
// writable_paths override against allow_write_override and denied_paths.
func ResolveRolePolicy(cfg config.SubagentConfig, roleName string, overrideWritable []string) (*ResolvedRolePolicy, error) {
	trimmedRole := strings.TrimSpace(roleName)
	if len(cfg.Roles) == 0 {
		if trimmedRole != "" {
			return nil, fmt.Errorf("unknown subagent role %q (no subagent.roles configured)", trimmedRole)
		}
		if len(overrideWritable) > 0 {
			for _, p := range overrideWritable {
				if err := validateRelativeRoleGlob(p); err != nil {
					return nil, fmt.Errorf("invalid writable_paths entry %q: %w", p, err)
				}
			}
			return &ResolvedRolePolicy{
				WritablePaths: append([]string(nil), overrideWritable...),
				DeniedPaths:   []string{".git", ".git/**", "**/.git", "**/.git/**"},
				EnforceScope:  true,
			}, nil
		}
		return &ResolvedRolePolicy{}, nil
	}

	if trimmedRole == "" {
		names := make([]string, 0, len(cfg.Roles))
		for k := range cfg.Roles {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("subagent.roles is configured; specify role (available: %s)", strings.Join(names, ", "))
	}

	roleCfg, ok := cfg.Roles[trimmedRole]
	if !ok {
		names := make([]string, 0, len(cfg.Roles))
		for k := range cfg.Roles {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("unknown subagent role %q (available: %s)", trimmedRole, strings.Join(names, ", "))
	}

	denied := make([]string, 0, len(roleCfg.DeniedPaths)+2)
	denied = append(denied, ".git", ".git/**", "**/.git", "**/.git/**")
	denied = append(denied, roleCfg.DeniedPaths...)
	//Why: Keep "**/.git/**" out of glob-overlap checks so valid narrow recursive overrides
	// (e.g. "internal/helper/**") are not false-rejected; explicit .git segments are blocked by
	// validateRelativeRoleGlob and runtime EnforceWritePolicy still protects all nested .git dirs.
	overrideDenied := make([]string, 0, len(roleCfg.DeniedPaths)+2)
	overrideDenied = append(overrideDenied, ".git", ".git/**")
	overrideDenied = append(overrideDenied, roleCfg.DeniedPaths...)

	writable := append([]string(nil), roleCfg.WritablePaths...)
	if len(overrideWritable) > 0 {
		if !roleCfg.AllowWriteOverride {
			return nil, fmt.Errorf("role %q does not permit writable_paths override (allow_write_override=false)", trimmedRole)
		}
		cleaned := make([]string, 0, len(overrideWritable))
		for _, raw := range overrideWritable {
			p := strings.TrimSpace(raw)
			if err := validateRelativeRoleGlob(p); err != nil {
				return nil, fmt.Errorf("invalid writable_paths override %q: %w", raw, err)
			}
			if matchesRoleAnyGlob(p, denied) || overlapsRoleAnyGlob(p, overrideDenied) {
				return nil, fmt.Errorf("writable_paths override %q conflicts with role %q denied_paths", raw, trimmedRole)
			}
			cleaned = append(cleaned, p)
		}
		writable = cleaned
	}

	execMode := strings.ToLower(strings.TrimSpace(roleCfg.ExecMode))
	if execMode == "direct" {
		execMode = "subagent"
	}

	return &ResolvedRolePolicy{
		RoleName:      trimmedRole,
		Model:         strings.TrimSpace(roleCfg.Model),
		Provider:      strings.TrimSpace(roleCfg.LLMProvider),
		ExtraArgs:     append([]string(nil), roleCfg.ExtraArgs...),
		ExecMode:      execMode,
		WritablePaths: writable,
		DeniedPaths:   denied,
		SystemPrompt:  strings.TrimSpace(roleCfg.SystemPrompt),
		Timeout:       roleCfg.Timeout.Duration,
		EnforceScope:  true,
	}, nil
}

func validateRelativeRoleGlob(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return errors.New("path pattern cannot be empty")
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return errors.New("contains control characters")
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") {
		return errors.New("must be relative to repository root")
	}
	for _, seg := range strings.Split(strings.ReplaceAll(s, "\\", "/"), "/") {
		if seg == ".." {
			return errors.New("cannot contain '..' traversal")
		}
		if strings.EqualFold(seg, ".git") {
			return errors.New("cannot target .git metadata")
		}
	}
	return nil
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
	if err := captureGitMetadataSnapshot(root, repoRoot, files, symlinks, dirs, other, skippedDirs, checkCap, captureData, &capturedBytes, skippedBudget); err != nil {
		return nil, err
	}
	if err := walkRootFiles(root, repoRoot, "", files, symlinks, dirs, other, skippedDirs, captureData, &capturedBytes, skippedBudget); err != nil {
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

func hashFileInRoot(root *os.Root, rel string) ([32]byte, error) {
	var zero [32]byte
	f, err := root.Open(rel)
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

func captureRegularFile(root *os.Root, rel string, info fs.FileInfo, captureData bool, capturedBytes *int64) (snapshotEntry, error) {
	if !captureData || info.Size() > maxSnapshotFileBytes || *capturedBytes+info.Size() > maxSnapshotTotalBytes {
		sum, err := hashFileInRoot(root, rel)
		if err != nil {
			return snapshotEntry{}, fmt.Errorf("hash %q: %w", rel, err)
		}
		return snapshotEntry{hash: sum, mode: normalizeSnapshotMode(info.Mode()), captured: false}, nil
	}
	limit := int64(maxSnapshotFileBytes)
	if rem := maxSnapshotTotalBytes - *capturedBytes; rem < limit {
		limit = rem
	}
	f, openErr := root.Open(rel)
	if openErr != nil {
		return snapshotEntry{}, fmt.Errorf("open %q: %w", rel, openErr)
	}
	data, readErr := io.ReadAll(io.LimitReader(f, limit+1))
	_ = f.Close()
	if readErr != nil {
		return snapshotEntry{}, fmt.Errorf("read %q: %w", rel, readErr)
	}
	if int64(len(data)) > limit {
		sum, err := hashFileInRoot(root, rel)
		if err != nil {
			return snapshotEntry{}, fmt.Errorf("hash %q: %w", rel, err)
		}
		return snapshotEntry{hash: sum, mode: normalizeSnapshotMode(info.Mode()), captured: false}, nil
	}
	*capturedBytes += int64(len(data))
	return snapshotEntry{
		hash:     sha256.Sum256(data),
		mode:     normalizeSnapshotMode(info.Mode()),
		data:     data,
		captured: true,
	}, nil
}

func captureGitMetadataSnapshot(root *os.Root, repoRoot string, files map[string]snapshotEntry, symlinks map[string]string, dirs map[string]fs.FileMode, other map[string]fs.FileMode, skippedDirs map[string][32]byte, checkCap func() error, captureData bool, capturedBytes *int64, skippedBudget *skippedDirBudget) error {
	gitInfo, err := root.Lstat(".git")
	if err != nil || !gitInfo.IsDir() {
		return nil
	}

	captureSingle := func(rel string) error {
		info, err := root.Lstat(rel)
		if err != nil {
			return nil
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
		entry, capErr := captureRegularFile(root, rel, info, captureData, capturedBytes)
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
			return nil
		}
		entries, rdErr := d.ReadDir(-1)
		_ = d.Close()
		if rdErr != nil {
			return nil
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

func walkRootFiles(root *os.Root, repoRoot, relDir string, out map[string]snapshotEntry, symlinks map[string]string, dirs map[string]fs.FileMode, other map[string]fs.FileMode, skippedDirs map[string][32]byte, captureData bool, capturedBytes *int64, skippedBudget *skippedDirBudget) error {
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
				digest, digestErr := hashSkippedDirTree(root, repoRoot, rel, skippedBudget)
				if digestErr != nil {
					return digestErr
				}
				skippedDirs[rel] = digest
				continue
			}
			if err := walkRootFiles(root, repoRoot, rel, out, symlinks, dirs, other, skippedDirs, captureData, capturedBytes, skippedBudget); err != nil {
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
		snapEntry, capErr := captureRegularFile(root, rel, info, captureData, capturedBytes)
		if capErr != nil {
			return capErr
		}
		out[rel] = snapEntry
	}
	return nil
}

// WritePolicyAudit records the post-run enforcement outcome.
type WritePolicyAudit struct {
	PolicyViolation bool     `json:"policy_violation"`
	AllowedChanges  []string `json:"allowed_changes,omitempty"`
	ViolatedPaths   []string `json:"violated_paths,omitempty"`
	RolledBackPaths []string `json:"rolled_back_paths,omitempty"`
	UnrestoredPaths []string `json:"unrestored_paths,omitempty"`
}

// EnforceWritePolicy compares the post-run workspace against baseline snap, rolls back
// any created/modified/deleted file outside writableGlobs or inside deniedGlobs, and
// returns a structured WritePolicyAudit.
func EnforceWritePolicy(snap *WorkspaceSnapshot, repoRoot string, writableGlobs, deniedGlobs []string) (*WritePolicyAudit, error) {
	if snap == nil {
		return &WritePolicyAudit{}, nil
	}
	// Post-run comparison only needs hashes and metadata, avoiding a second in-memory copy
	// of workspace file contents while the baseline snapshot is still held.
	after, err := captureWorkspaceSnapshot(repoRoot, false)
	if err != nil {
		audit := recoverBaselineOnSnapshotError(snap, repoRoot, writableGlobs, deniedGlobs)
		return audit, fmt.Errorf("post-run workspace snapshot: %w", err)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repo root for rollback: %w", err)
	}
	defer func() { _ = root.Close() }()

	audit := &WritePolicyAudit{}
	violatedSet := make(map[string]struct{})
	rolledBackSet := make(map[string]struct{})
	recordViolation := func(rel string) {
		audit.PolicyViolation = true
		if _, dup := violatedSet[rel]; !dup {
			violatedSet[rel] = struct{}{}
			audit.ViolatedPaths = append(audit.ViolatedPaths, rel)
		}
	}
	recordRollback := func(rel string) {
		if _, dup := rolledBackSet[rel]; !dup {
			rolledBackSet[rel] = struct{}{}
			audit.RolledBackPaths = append(audit.RolledBackPaths, rel)
		}
	}
	isPermitted := func(rel string) bool {
		// Never permit edits to root or nested .git metadata (e.g. .git/config, sub/.git/config).
		if hasGitMetadataSegment(rel) {
			return false
		}
		if matchesRoleAnyGlob(rel, deniedGlobs) {
			return false
		}
		if len(writableGlobs) == 0 {
			return false
		}
		return matchesRoleAnyGlob(rel, writableGlobs)
	}

	// 1. Check created or modified symlinks FIRST (unconditionally treated as policy violations).
	// Removing planted symlinks before regular-file restoration ensures a subagent cannot
	// delete a protected regular file by replacing it with a same-named symlink.
	for rel, curTarget := range after.symlinks {
		origTarget, existed := snap.symlinks[rel]
		if existed && origTarget == curTarget {
			continue
		}
		recordViolation(rel)
		if rmErr := root.Remove(rel); rmErr == nil {
			if existed {
				if symErr := os.Symlink(origTarget, filepath.Join(repoRoot, filepath.FromSlash(rel))); symErr == nil {
					recordRollback(rel)
				}
			} else {
				recordRollback(rel)
			}
		}
	}

	// 1b. Check created non-regular files (FIFOs, sockets, devices) unconditionally as violations.
	for rel := range after.other {
		if _, existed := snap.other[rel]; existed {
			continue
		}
		recordViolation(rel)
		if rmErr := root.Remove(rel); rmErr == nil {
			recordRollback(rel)
		}
	}

	// 2. Check created or modified regular files.
	for rel, cur := range after.files {
		orig, existed := snap.files[rel]
		changed := !existed || orig.hash != cur.hash || orig.mode != cur.mode
		if !changed {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if !existed {
			if rmErr := root.Remove(rel); rmErr == nil {
				recordRollback(rel)
			}
		} else if orig.hash == cur.hash && orig.mode != cur.mode {
			if chmodErr := root.Chmod(rel, orig.mode); chmodErr == nil {
				recordRollback(rel)
			}
		} else if orig.captured {
			if restoreErr := restoreFileInRoot(root, rel, orig.data, orig.mode); restoreErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 3. Check deleted regular files (including files replaced by a symlink or directory).
	for rel, orig := range snap.files {
		if _, stillExists := after.files[rel]; stillExists {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if orig.captured {
			if restoreErr := restoreFileInRoot(root, rel, orig.data, orig.mode); restoreErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 3b. Remove newly created skipped dependency subtrees (e.g. rogue/node_modules)
	// BEFORE removing newly created parent directories so parent removal does not fail ENOTEMPTY.
	for rel := range after.skippedDirs {
		if _, existed := snap.skippedDirs[rel]; existed {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if rmErr := removeDirTreeInRoot(root, rel); rmErr == nil {
			recordRollback(rel)
		}
	}

	// 4. Check created directories outside permitted scope (remove deepest-first).
	var createdDirs []string
	for rel := range after.dirs {
		if _, existed := snap.dirs[rel]; !existed {
			createdDirs = append(createdDirs, rel)
		}
	}
	sort.Slice(createdDirs, func(i, j int) bool {
		return len(createdDirs[i]) > len(createdDirs[j])
	})
	isAncestorOfAllowed := func(dirRel string) bool {
		prefix := dirRel + "/"
		for _, allowed := range audit.AllowedChanges {
			if strings.HasPrefix(allowed, prefix) {
				return true
			}
		}
		return false
	}
	for _, rel := range createdDirs {
		if isPermitted(rel) || isAncestorOfAllowed(rel) {
			continue
		}
		// Skip paths that were originally regular files or symlinks (already restored above).
		if _, wasFile := snap.files[rel]; wasFile {
			continue
		}
		if _, wasSym := snap.symlinks[rel]; wasSym {
			continue
		}
		if _, rolledSkipped := rolledBackSet[rel]; rolledSkipped {
			continue
		}
		if info, lerr := root.Lstat(rel); lerr != nil || !info.IsDir() {
			continue
		}
		recordViolation(rel)
		if rmErr := root.Remove(rel); rmErr == nil {
			recordRollback(rel)
		}
	}

	// 5. Check deleted directories outside permitted scope (recreate shallowest-first).
	var deletedDirs []string
	for rel := range snap.dirs {
		if _, stillExists := after.dirs[rel]; !stillExists {
			deletedDirs = append(deletedDirs, rel)
		}
	}
	sort.Slice(deletedDirs, func(i, j int) bool {
		return len(deletedDirs[i]) < len(deletedDirs[j])
	})
	for _, rel := range deletedDirs {
		if isPermitted(rel) {
			continue
		}
		recordViolation(rel)
		perm := snap.dirs[rel]
		if perm == 0 {
			perm = 0o755
		}
		if mkErr := root.Mkdir(rel, perm); mkErr == nil {
			_ = root.Chmod(rel, perm)
			recordRollback(rel)
		} else if errors.Is(mkErr, os.ErrExist) {
			if chErr := root.Chmod(rel, perm); chErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 5b. Check permission mode changes on pre-existing directories outside permitted scope.
	for rel, origPerm := range snap.dirs {
		curPerm, stillExists := after.dirs[rel]
		if !stillExists || curPerm == origPerm {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if origPerm == 0 {
			origPerm = 0o755
		}
		if chErr := root.Chmod(rel, origPerm); chErr == nil {
			recordRollback(rel)
		}
	}

	// 6. Check deleted symlinks AFTER deleted directories are recreated so symlinks
	// inside deleted directories can be restored cleanly without ENOENT.
	for rel, origTarget := range snap.symlinks {
		if _, stillExists := after.symlinks[rel]; stillExists {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
		if parent := path.Dir(rel); parent != "." && parent != "" {
			if mkErr := root.MkdirAll(parent, 0o755); mkErr != nil {
				continue
			}
		}
		// Clear any replacement directory or file planted at the former symlink path.
		if info, lerr := root.Lstat(rel); lerr == nil {
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				if rmErr := removeDirTreeInRoot(root, rel); rmErr != nil {
					continue
				}
			} else {
				if rmErr := root.Remove(rel); rmErr != nil {
					continue
				}
			}
		}
		if symErr := os.Symlink(origTarget, filepath.Join(repoRoot, filepath.FromSlash(rel))); symErr == nil {
			recordRollback(rel)
		}
	}

	// 7. Check pre-existing skipped dependency trees (node_modules, vendor, .venv) and .git/objects
	// via deterministic tree digests so writes inside them cannot bypass write policy.
	// (Newly created skipped trees were already removed in step 3b.)
	for rel, afterDigest := range after.skippedDirs {
		origDigest, existed := snap.skippedDirs[rel]
		if !existed {
			continue
		}
		if origDigest == afterDigest {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
	}
	for rel := range snap.skippedDirs {
		if _, stillExists := after.skippedDirs[rel]; stillExists {
			continue
		}
		if isPermitted(rel) {
			audit.AllowedChanges = append(audit.AllowedChanges, rel)
			continue
		}
		recordViolation(rel)
	}

	for _, rel := range audit.ViolatedPaths {
		if _, ok := rolledBackSet[rel]; !ok {
			audit.UnrestoredPaths = append(audit.UnrestoredPaths, rel)
		}
	}

	sort.Strings(audit.AllowedChanges)
	sort.Strings(audit.ViolatedPaths)
	sort.Strings(audit.RolledBackPaths)
	sort.Strings(audit.UnrestoredPaths)
	if len(audit.UnrestoredPaths) > 0 {
		return audit, fmt.Errorf(
			"incomplete write-policy rollback: %d violated path(s) could not be restored (%s); rolled back: [%s]",
			len(audit.UnrestoredPaths),
			strings.Join(audit.UnrestoredPaths, ", "),
			strings.Join(audit.RolledBackPaths, ", "),
		)
	}
	return audit, nil
}

// FormatWritePolicyFooter renders a clear policy violation footer for task output & notifications.
func FormatWritePolicyFooter(audit *WritePolicyAudit) string {
	if audit == nil || !audit.PolicyViolation {
		return ""
	}
	var b strings.Builder
	if len(audit.UnrestoredPaths) > 0 {
		b.WriteString("\n=== POLICY VIOLATION (INCOMPLETE ROLLBACK) ===\n")
	} else {
		b.WriteString("\n=== POLICY VIOLATION (ROLLED BACK) ===\n")
	}
	b.WriteString("policy_violation: true\n")
	b.WriteString("violated_paths: " + strings.Join(audit.ViolatedPaths, ", ") + "\n")
	b.WriteString("rolled_back_paths: " + strings.Join(audit.RolledBackPaths, ", ") + "\n")
	if len(audit.UnrestoredPaths) > 0 {
		b.WriteString("unrestored_paths: " + strings.Join(audit.UnrestoredPaths, ", ") + "\n")
	}
	return b.String()
}

// FormatWritePolicyErrorFooter renders an explicit fail-closed policy enforcement error
// footer when post-run snapshot capture or rollback cannot complete (e.g. snapshot cap overflow).
func FormatWritePolicyErrorFooter(err error) string {
	if err == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n=== WRITE POLICY ENFORCEMENT FAILED ===\n")
	b.WriteString("policy_violation: true\n")
	b.WriteString("enforcement_error: " + err.Error() + "\n")
	return b.String()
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
	return root.Rename(tmpRel, relPath)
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

// DeriveLandlockRWDirs returns concrete existing directory paths under repoRoot that
// correspond to writableGlobs for Linux Landlock confinement in direct mode.
// Any path traversing or resolving through a symlink (or escaping repoRoot) is rejected
// so repository-controlled symlinks cannot widen Landlock RW access outside the repo.
func DeriveLandlockRWDirs(repoRoot string, writableGlobs []string) []string {
	return DeriveLandlockRWDirsWithDenied(repoRoot, writableGlobs, nil)
}

// DeriveLandlockRWDirsWithDenied is like DeriveLandlockRWDirs but also excludes concrete
// candidate paths that directly match any role denied_paths glob.
func DeriveLandlockRWDirsWithDenied(repoRoot string, writableGlobs, deniedGlobs []string) []string {
	realRepoRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		realRepoRoot = filepath.Clean(repoRoot)
	} else {
		realRepoRoot = filepath.Clean(realRepoRoot)
	}
	repoPrefix := realRepoRoot + string(filepath.Separator)
	seen := make(map[string]struct{})
	var dirs []string
	for _, raw := range writableGlobs {
		g := strings.Trim(filepath.ToSlash(strings.TrimSpace(raw)), "/")
		if g == "" {
			continue
		}
		segs := strings.Split(g, "/")
		var concrete []string
		for _, seg := range segs {
			if strings.ContainsAny(seg, "*?[") {
				break
			}
			concrete = append(concrete, seg)
		}
		if len(concrete) == 0 {
			// Pattern starts with a wildcard (e.g. "**/*_test.go"): Landlock cannot filter by
			// filename glob, so allow repoRoot in Landlock and rely on post-run snapshot rollback.
			return []string{repoRoot}
		}
		// Reject any symlink component from repoRoot down to candidate so a repo-controlled
		// symlink (e.g. docs -> /etc) can never be granted a Landlock RW rule.
		// If a concrete writable target does not exist yet, fall back to its deepest existing
		// ancestor directory (up to repoRoot) so Landlock permits creating new files/dirs there.
		cur := repoRoot
		deepestExisting := repoRoot
		hasInvalid := false
		missingLeaf := false
		var leafInfo fs.FileInfo
		for _, seg := range concrete {
			cur = filepath.Join(cur, seg)
			linfo, lerr := os.Lstat(cur)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					missingLeaf = true
					break
				}
				hasInvalid = true
				break
			}
			if linfo.Mode()&fs.ModeSymlink != 0 {
				hasInvalid = true
				break
			}
			deepestExisting = cur
			leafInfo = linfo
		}
		if hasInvalid {
			continue
		}
		candidate := deepestExisting
		if missingLeaf {
			// Cannot create children under an existing regular file.
			if leafInfo != nil && !leafInfo.IsDir() {
				continue
			}
		} else if leafInfo == nil || (!leafInfo.IsDir() && !leafInfo.Mode().IsRegular()) {
			continue
		}
		realCand, evalErr := filepath.EvalSymlinks(candidate)
		if evalErr != nil {
			continue
		}
		realCand = filepath.Clean(realCand)
		if realCand != realRepoRoot && !strings.HasPrefix(realCand, repoPrefix) {
			continue
		}
		if len(deniedGlobs) > 0 && realCand != realRepoRoot {
			relCand := filepath.ToSlash(strings.TrimPrefix(realCand, repoPrefix))
			if matchesRoleAnyGlob(relCand, deniedGlobs) {
				continue
			}
		}
		if _, ok := seen[candidate]; !ok {
			seen[candidate] = struct{}{}
			dirs = append(dirs, candidate)
		}
	}
	sort.Strings(dirs)
	return dirs
}

// deriveConcreteDeniedPaths resolves concrete non-symlink existing files or directories
// under repoRoot named by deniedGlobs so Docker scoped mounts can overlay them read-only.
func deriveConcreteDeniedPaths(repoRoot string, deniedGlobs []string) []string {
	realRepoRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		realRepoRoot = filepath.Clean(repoRoot)
	} else {
		realRepoRoot = filepath.Clean(realRepoRoot)
	}
	repoPrefix := realRepoRoot + string(filepath.Separator)
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range deniedGlobs {
		g := strings.Trim(filepath.ToSlash(strings.TrimSpace(raw)), "/")
		if g == "" {
			continue
		}
		segs := strings.Split(g, "/")
		var concrete []string
		for _, seg := range segs {
			if strings.ContainsAny(seg, "*?[") {
				break
			}
			concrete = append(concrete, seg)
		}
		if len(concrete) == 0 {
			continue
		}
		cur := repoRoot
		valid := true
		var leafInfo fs.FileInfo
		for _, seg := range concrete {
			cur = filepath.Join(cur, seg)
			linfo, lerr := os.Lstat(cur)
			if lerr != nil || linfo.Mode()&fs.ModeSymlink != 0 {
				valid = false
				break
			}
			leafInfo = linfo
		}
		if !valid || leafInfo == nil || (!leafInfo.IsDir() && !leafInfo.Mode().IsRegular()) {
			continue
		}
		realCand, evalErr := filepath.EvalSymlinks(cur)
		if evalErr != nil {
			continue
		}
		realCand = filepath.Clean(realCand)
		if realCand == realRepoRoot || !strings.HasPrefix(realCand, repoPrefix) {
			continue
		}
		if _, ok := seen[cur]; !ok {
			seen[cur] = struct{}{}
			out = append(out, cur)
		}
	}
	sort.Strings(out)
	return out
}

func matchesRoleAnyGlob(relPath string, globs []string) bool {
	slashed := filepath.ToSlash(relPath)
	for _, g := range globs {
		if matchRoleGlob(strings.TrimSpace(g), slashed) {
			return true
		}
	}
	return false
}

// overlapsRoleAnyGlob reports whether a writable glob pattern can match any path also
// matched by any glob in denied.
func overlapsRoleAnyGlob(pattern string, denied []string) bool {
	p := strings.Trim(filepath.ToSlash(strings.TrimSpace(pattern)), "/")
	if p == "" {
		return false
	}
	for _, raw := range denied {
		d := strings.Trim(filepath.ToSlash(strings.TrimSpace(raw)), "/")
		if d == "" {
			continue
		}
		if roleGlobsOverlap(p, d) {
			return true
		}
	}
	return false
}

func roleGlobsOverlap(a, b string) bool {
	aSegs := strings.Split(a, "/")
	bSegs := strings.Split(b, "/")
	memo := make(map[[2]int]bool, (len(aSegs)+1)*(len(bSegs)+1))
	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		key := [2]int{i, j}
		if v, ok := memo[key]; ok {
			return v
		}
		var res bool
		switch {
		case i == len(aSegs) && j == len(bSegs):
			res = true
		case i < len(aSegs) && aSegs[i] == "**":
			res = dp(i+1, j) || (j < len(bSegs) && dp(i, j+1))
		case j < len(bSegs) && bSegs[j] == "**":
			res = dp(i, j+1) || (i < len(aSegs) && dp(i+1, j))
		case i == len(aSegs) || j == len(bSegs):
			res = false
		default:
			res = segmentGlobsOverlap(aSegs[i], bSegs[j]) && dp(i+1, j+1)
		}
		memo[key] = res
		return res
	}
	return dp(0, 0)
}

type segmentAtomKind uint8

const (
	atomLit segmentAtomKind = iota
	atomAny
	atomStar
	atomClass
)

type segmentAtom struct {
	kind   segmentAtomKind
	lit    rune
	negate bool
	ranges [][2]rune
}

func parseSegmentGlob(pattern string) ([]segmentAtom, bool) {
	runes := []rune(pattern)
	atoms := make([]segmentAtom, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if len(atoms) == 0 || atoms[len(atoms)-1].kind != atomStar {
				atoms = append(atoms, segmentAtom{kind: atomStar})
			}
		case '?':
			atoms = append(atoms, segmentAtom{kind: atomAny})
		case '\\':
			if i+1 >= len(runes) {
				return nil, false
			}
			i++
			atoms = append(atoms, segmentAtom{kind: atomLit, lit: runes[i]})
		case '[':
			i++
			neg := false
			if i < len(runes) && runes[i] == '^' {
				neg = true
				i++
			}
			var ranges [][2]rune
			closed := false
			for i < len(runes) {
				if runes[i] == ']' && len(ranges) > 0 {
					closed = true
					break
				}
				lo := runes[i]
				if lo == '\\' && i+1 < len(runes) {
					i++
					lo = runes[i]
				}
				hi := lo
				if i+2 < len(runes) && runes[i+1] == '-' && runes[i+2] != ']' {
					i += 2
					hi = runes[i]
					if hi == '\\' && i+1 < len(runes) {
						i++
						hi = runes[i]
					}
				}
				if lo > hi {
					return nil, false
				}
				ranges = append(ranges, [2]rune{lo, hi})
				i++
			}
			if !closed {
				return nil, false
			}
			atoms = append(atoms, segmentAtom{kind: atomClass, negate: neg, ranges: ranges})
		default:
			atoms = append(atoms, segmentAtom{kind: atomLit, lit: runes[i]})
		}
	}
	return atoms, true
}

func (a segmentAtom) matchesRune(r rune) bool {
	switch a.kind {
	case atomAny:
		return r != '/'
	case atomLit:
		return r == a.lit
	case atomClass:
		if r == '/' {
			return false
		}
		inRange := false
		for _, rg := range a.ranges {
			if r >= rg[0] && r <= rg[1] {
				inRange = true
				break
			}
		}
		if a.negate {
			return !inRange
		}
		return inRange
	default:
		return false
	}
}

func atomsOverlapSingleChar(a, b segmentAtom) bool {
	if a.kind == atomAny || b.kind == atomAny {
		return true
	}
	if a.kind == atomLit {
		return b.matchesRune(a.lit)
	}
	if b.kind == atomLit {
		return a.matchesRune(b.lit)
	}
	// Both are character classes: check boundary candidates plus a witness outside ranges.
	candidates := make([]rune, 0, len(a.ranges)*2+len(b.ranges)*2+4)
	for _, rg := range a.ranges {
		candidates = append(candidates, rg[0], rg[1])
	}
	for _, rg := range b.ranges {
		candidates = append(candidates, rg[0], rg[1])
	}
	candidates = append(candidates, 'a', 'A', '0', '_', '\u0100')
	for _, c := range candidates {
		if a.matchesRune(c) && b.matchesRune(c) {
			return true
		}
	}
	if a.negate && b.negate {
		return true
	}
	return false
}

// segmentGlobsOverlap reports whether two single path-segment globs can match a common string.
func segmentGlobsOverlap(a, b string) bool {
	atomsA, okA := parseSegmentGlob(a)
	atomsB, okB := parseSegmentGlob(b)
	if !okA || !okB {
		// Fail closed on malformed glob syntax so invalid patterns cannot bypass overlap checks.
		return true
	}
	n, m := len(atomsA), len(atomsB)
	dp := make([][]bool, n+1)
	for i := range dp {
		dp[i] = make([]bool, m+1)
	}
	dp[n][m] = true
	for i := n; i >= 0; i-- {
		for j := m; j >= 0; j-- {
			if i == n && j == m {
				continue
			}
			switch {
			case i < n && atomsA[i].kind == atomStar:
				dp[i][j] = dp[i+1][j] || (j < m && dp[i][j+1])
			case j < m && atomsB[j].kind == atomStar:
				dp[i][j] = dp[i][j+1] || (i < n && dp[i+1][j])
			case i < n && j < m:
				dp[i][j] = atomsOverlapSingleChar(atomsA[i], atomsB[j]) && dp[i+1][j+1]
			}
		}
	}
	return dp[0][0]
}

func matchRoleGlob(pattern, target string) bool {
	if pattern == "" {
		return false
	}
	return matchRoleGlobSegments(strings.Split(filepath.ToSlash(pattern), "/"), strings.Split(filepath.ToSlash(target), "/"))
}

func matchRoleGlobSegments(pSegs, tSegs []string) bool {
	for len(pSegs) > 0 {
		if pSegs[0] == "**" {
			for len(pSegs) > 1 && pSegs[1] == "**" {
				pSegs = pSegs[1:]
			}
			if len(pSegs) == 1 {
				return true
			}
			for i := 0; i <= len(tSegs); i++ {
				if matchRoleGlobSegments(pSegs[1:], tSegs[i:]) {
					return true
				}
			}
			return false
		}
		if len(tSegs) == 0 {
			return false
		}
		ok, err := path.Match(pSegs[0], tSegs[0])
		if err != nil || !ok {
			return false
		}
		pSegs = pSegs[1:]
		tSegs = tSegs[1:]
	}
	return len(tSegs) == 0
}

// recoverBaselineOnSnapshotError performs a fail-closed emergency rollback from the
// baseline snapshot whenever post-run snapshot capture fails (for example, if a rogue
// subagent chmods a file to 0000 or creates more than maxSnapshotFiles entries to trigger
// a snapshot error). It restores all non-permitted baseline files, .git metadata, dirs,
// and symlinks, and sweeps newly created non-permitted entries.
func recoverBaselineOnSnapshotError(snap *WorkspaceSnapshot, repoRoot string, writableGlobs, deniedGlobs []string) *WritePolicyAudit {
	audit := &WritePolicyAudit{PolicyViolation: true}
	if snap == nil {
		return audit
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return audit
	}
	defer func() { _ = root.Close() }()

	violatedSet := make(map[string]struct{})
	rolledBackSet := make(map[string]struct{})
	recordViolation := func(rel string) {
		if _, dup := violatedSet[rel]; !dup {
			violatedSet[rel] = struct{}{}
			audit.ViolatedPaths = append(audit.ViolatedPaths, rel)
		}
	}
	recordRollback := func(rel string) {
		if _, dup := rolledBackSet[rel]; !dup {
			rolledBackSet[rel] = struct{}{}
			audit.RolledBackPaths = append(audit.RolledBackPaths, rel)
		}
	}
	isPermitted := func(rel string) bool {
		if hasGitMetadataSegment(rel) {
			return false
		}
		if matchesRoleAnyGlob(rel, deniedGlobs) {
			return false
		}
		if len(writableGlobs) == 0 {
			return false
		}
		return matchesRoleAnyGlob(rel, writableGlobs)
	}

	// 1. Ensure non-permitted baseline directories exist and are traversable (shallowest-first).
	baselineDirs := make([]string, 0, len(snap.dirs))
	for rel := range snap.dirs {
		baselineDirs = append(baselineDirs, rel)
	}
	sort.Slice(baselineDirs, func(i, j int) bool {
		return len(baselineDirs[i]) < len(baselineDirs[j])
	})
	for _, rel := range baselineDirs {
		if isPermitted(rel) {
			continue
		}
		origPerm := snap.dirs[rel]
		if origPerm == 0 {
			origPerm = 0o755
		}
		info, lerr := root.Lstat(rel)
		if lerr != nil {
			recordViolation(rel)
			if mkErr := root.MkdirAll(rel, origPerm.Perm()); mkErr == nil {
				_ = root.Chmod(rel, origPerm)
				recordRollback(rel)
			}
			continue
		}
		if !info.IsDir() || info.Mode()&fs.ModeSymlink != 0 {
			recordViolation(rel)
			if rmErr := root.Remove(rel); rmErr == nil {
				if mkErr := root.Mkdir(rel, origPerm.Perm()); mkErr == nil {
					_ = root.Chmod(rel, origPerm)
					recordRollback(rel)
				}
			}
			continue
		}
		if normalizeSnapshotMode(info.Mode()) != origPerm {
			recordViolation(rel)
			if chErr := root.Chmod(rel, origPerm); chErr == nil {
				recordRollback(rel)
			}
		}
	}

	// 2. Restore all non-permitted baseline regular files (including .git metadata).
	for rel, orig := range snap.files {
		if isPermitted(rel) {
			continue
		}
		needsRestore := false
		info, lerr := root.Lstat(rel)
		if lerr != nil || !info.Mode().IsRegular() || info.Mode()&fs.ModeSymlink != 0 {
			needsRestore = true
		} else {
			if normalizeSnapshotMode(info.Mode()) != orig.mode {
				needsRestore = true
			}
			sum, hashErr := hashFileInRoot(root, rel)
			if hashErr != nil || sum != orig.hash {
				needsRestore = true
			}
		}
		if !needsRestore {
			continue
		}
		recordViolation(rel)
		if lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			_ = root.Remove(rel)
		} else if lerr == nil && info.Mode().IsRegular() {
			// Ensure chmod-000 files are writable/replaceable before restoration.
			_ = root.Chmod(rel, 0o600)
		}
		if orig.captured {
			if restoreErr := restoreFileInRoot(root, rel, orig.data, orig.mode); restoreErr == nil {
				recordRollback(rel)
			}
		} else if lerr == nil && info.Mode().IsRegular() {
			if chErr := root.Chmod(rel, orig.mode); chErr == nil {
				if sum, hashErr := hashFileInRoot(root, rel); hashErr == nil && sum == orig.hash {
					recordRollback(rel)
				}
			}
		}
	}

	// 3. Restore all non-permitted baseline symlinks.
	for rel, origTarget := range snap.symlinks {
		if isPermitted(rel) {
			continue
		}
		info, lerr := root.Lstat(rel)
		if lerr == nil && info.Mode()&fs.ModeSymlink != 0 {
			if curTarget, rErr := os.Readlink(filepath.Join(repoRoot, filepath.FromSlash(rel))); rErr == nil && curTarget == origTarget {
				continue
			}
		}
		recordViolation(rel)
		if lerr == nil {
			if info.IsDir() && info.Mode()&fs.ModeSymlink == 0 {
				_ = removeDirTreeInRoot(root, rel)
			} else {
				_ = root.Remove(rel)
			}
		}
		if parent := path.Dir(rel); parent != "." && parent != "" {
			_ = root.MkdirAll(parent, 0o755)
		}
		if symErr := os.Symlink(origTarget, filepath.Join(repoRoot, filepath.FromSlash(rel))); symErr == nil {
			recordRollback(rel)
		}
	}

	// 4. Best-effort sweep of newly created non-permitted entries (without snapshot cap).
	var sweep func(relDir string)
	sweep = func(relDir string) {
		openTarget := "."
		if relDir != "" {
			openTarget = relDir
		}
		d, openErr := root.Open(openTarget)
		if openErr != nil {
			if relDir != "" {
				_ = root.Chmod(relDir, 0o700)
				d, openErr = root.Open(openTarget)
			}
			if openErr != nil {
				return
			}
		}
		entries, rdErr := d.ReadDir(-1)
		_ = d.Close()
		if rdErr != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			rel := name
			if relDir != "" {
				rel = relDir + "/" + name
			}
			if e.IsDir() && e.Type()&fs.ModeSymlink == 0 {
				//Why: Directories tracked via bounded tree digests (such as .git/objects
				// or pre-existing snapshotSkipDirs) live in snap.skippedDirs rather than
				// snap.dirs; check snap.skippedDirs and .git/objects before the "!existed"
				// branch so emergency recovery never recursively deletes baseline git
				// objects or pre-existing skipped directories.
				if _, existedSkipped := snap.skippedDirs[rel]; existedSkipped {
					continue
				}
				if strings.EqualFold(rel, ".git/objects") {
					continue
				}
				if _, existed := snap.dirs[rel]; !existed {
					if !isPermitted(rel) {
						// Only remove whole dir if no permitted files live beneath it.
						sweep(rel)
						if rmErr := root.Remove(rel); rmErr == nil {
							recordViolation(rel)
							recordRollback(rel)
						}
					}
					continue
				}
				if _, skip := snapshotSkipDirs[strings.ToLower(name)]; skip && !strings.EqualFold(rel, ".git") {
					continue
				}
				sweep(rel)
				continue
			}
			if e.Type()&fs.ModeSymlink != 0 {
				if _, existed := snap.symlinks[rel]; !existed {
					recordViolation(rel)
					if rmErr := root.Remove(rel); rmErr == nil {
						recordRollback(rel)
					}
				}
				continue
			}
			if _, existed := snap.files[rel]; !existed {
				//Why: Pre-existing non-regular entries (FIFOs, sockets) are recorded in
				// snap.other rather than snap.files; preserve them during emergency recovery.
				if _, existedOther := snap.other[rel]; existedOther {
					continue
				}
				if isPermitted(rel) {
					continue
				}
				recordViolation(rel)
				_ = root.Chmod(rel, 0o600)
				if rmErr := root.Remove(rel); rmErr == nil {
					recordRollback(rel)
				}
			}
		}
	}
	sweep("")

	for _, rel := range audit.ViolatedPaths {
		if _, ok := rolledBackSet[rel]; !ok {
			audit.UnrestoredPaths = append(audit.UnrestoredPaths, rel)
		}
	}
	sort.Strings(audit.ViolatedPaths)
	sort.Strings(audit.RolledBackPaths)
	sort.Strings(audit.UnrestoredPaths)
	return audit
}

// Why: Use case-insensitive .git segment matching so case-insensitive filesystems
// (macOS/Windows) cannot bypass metadata write protection via paths like .GIT/config.
func hasGitMetadataSegment(rel string) bool {
	clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(rel)), "./"))
	for _, seg := range strings.Split(clean, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}
