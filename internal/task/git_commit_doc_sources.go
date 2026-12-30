package task

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	gogit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/index"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/hsz1273327/workspace-mcp/internal/security"
)

type commitDocSource interface {
	Exists(relPath string) (bool, error)
	ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error)
}

type caseInsensitiveSiblingFinder interface {
	FindSiblingsCaseInsensitive(relPath string) ([]string, error)
}

const (
	maxDocDirEntries = 10000
)

var (
	maxDocDirProbes      = 256
	maxDocSiblingMatches = maxDocDirEntries
)

// asciiLower folds only ASCII A-Z to a-z so index, ref, and worktree lookups
// use identical deterministic case folding independent of host locale.
func asciiLower(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			if b.Len() == 0 {
				b.Grow(len(s))
				b.WriteString(s[:i])
			}
			b.WriteByte(c + ('a' - 'A'))
		} else if b.Len() > 0 {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

type dirMatchEntry struct {
	name          string
	mayBeDir      bool
	isRegularFile bool
}

func isRegularGoGitMode(mode filemode.FileMode) bool {
	return mode == filemode.Regular || mode == filemode.Executable
}

// openGoGitRepo opens repoRoot in-process via go-git with EnableDotGitCommonDir so
// linked worktrees work while avoiding git CLI subprocesses, pathspec parsing, and
// replace-ref indirection.
func openGoGitRepo(repoRoot string) (*gogit.Repository, error) {
	return gogit.PlainOpenWithOptions(repoRoot, &gogit.PlainOpenOptions{
		EnableDotGitCommonDir: true,
	})
}

func readGoGitBlobPrefix(repo *gogit.Repository, hash plumbing.Hash, maxBytes int64) ([]byte, error) {
	blob, err := repo.BlobObject(hash)
	if err != nil {
		return nil, err
	}
	r, err := blob.Reader()
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	return io.ReadAll(io.LimitReader(r, maxBytes))
}

type rootDocSource struct {
	root       *security.SafeRoot
	dirEntries map[string]map[string][]dirMatchEntry
}

func (s *rootDocSource) openSafe(relPath string) (*os.File, error) {
	return security.OpenReadOnlyInRoot(s.root, relPath, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
}

func (s *rootDocSource) Exists(relPath string) (bool, error) {
	f, err := s.openSafe(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		//Why: RegularOnly rejects both directories and FIFOs with ErrPathInvalidInput.
		// Probe with symlink-free O_DIRECTORY (ReadDirNamesInRoot, maxEntries=1) to
		// distinguish genuine directories (ignored as non-doc entries to match index/ref
		// sources) while keeping FIFOs, symlinks, and invalid paths fail-closed.
		if errors.Is(err, security.ErrPathInvalidInput) {
			if _, dirErr := security.ReadDirNamesInRoot(s.root, relPath, true, 1); dirErr == nil || errors.Is(dirErr, security.ErrDirEntryLimitExceeded) {
				return false, nil
			}
		}
		return false, err
	}
	_ = f.Close()
	return true, nil
}

func (s *rootDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	f, err := s.openSafe(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, false, err
	}
	return b, true, nil
}

// findCaseInsensitivePathsInDirs walks every directory segment of dir using ASCII-only
// case folding via listDir and collects matching leaf paths under strict cumulative
// directory-probe and candidate-match budgets.
func findCaseInsensitivePathsInDirs(dir, baseLower string, listDir func(curDir string) (map[string][]dirMatchEntry, error)) ([]string, error) {
	candDirs := []string{"."}
	dirProbes := 0
	probe := func(curDir string) (map[string][]dirMatchEntry, error) {
		dirProbes++
		if dirProbes > maxDocDirProbes {
			return nil, fmt.Errorf("case-insensitive directory lookup exceeded max directory probes (%d)", maxDocDirProbes)
		}
		return listDir(curDir)
	}
	if dir != "." {
		for _, seg := range strings.Split(dir, "/") {
			segLower := asciiLower(seg)
			var nextDirs []string
			for _, curDir := range candDirs {
				entries, err := probe(curDir)
				if err != nil {
					return nil, err
				}
				for _, entry := range entries[segLower] {
					if !entry.mayBeDir {
						continue
					}
					next := entry.name
					if curDir != "." {
						next = curDir + "/" + entry.name
					}
					nextDirs = append(nextDirs, next)
					if len(nextDirs) > maxDocDirEntries {
						return nil, fmt.Errorf("case-insensitive directory expansion exceeded max entries (%d)", maxDocDirEntries)
					}
				}
			}
			if len(nextDirs) == 0 {
				return nil, nil
			}
			candDirs = nextDirs
		}
	}
	var out []string
	for _, curDir := range candDirs {
		entries, err := probe(curDir)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries[baseLower] {
			if !entry.isRegularFile {
				continue
			}
			cand := entry.name
			if curDir != "." {
				cand = curDir + "/" + entry.name
			}
			out = append(out, cand)
			if len(out) > maxDocSiblingMatches {
				return nil, fmt.Errorf("case-insensitive sibling lookup exceeded max matches (%d)", maxDocSiblingMatches)
			}
		}
	}
	return out, nil
}

func (s *rootDocSource) readDirCached(dir string) (map[string][]dirMatchEntry, error) {
	if entries, cached := s.dirEntries[dir]; cached {
		return entries, nil
	}
	names, err := security.ReadDirNamesInRoot(s.root, dir, true, maxDocDirEntries)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if s.dirEntries == nil {
				s.dirEntries = make(map[string]map[string][]dirMatchEntry)
			}
			s.dirEntries[dir] = nil
			return nil, nil
		}
		//Why: ReadDirNamesInRoot maps ENOTDIR to ErrPathInvalidInput for both colliding
		// regular files (e.g. a regular file named "Docs" alongside "docs/") and special
		// files such as FIFOs. Only ignore confirmed regular-file collisions; keep FIFOs,
		// sockets, devices, and invalid paths fail-closed.
		if errors.Is(err, security.ErrPathInvalidInput) {
			if f, openErr := s.openSafe(dir); openErr == nil {
				_ = f.Close()
				if s.dirEntries == nil {
					s.dirEntries = make(map[string]map[string][]dirMatchEntry)
				}
				s.dirEntries[dir] = nil
				return nil, nil
			}
		}
		return nil, err
	}
	slices.Sort(names)
	entries := make(map[string][]dirMatchEntry, len(names))
	for _, name := range names {
		lower := asciiLower(name)
		entries[lower] = append(entries[lower], dirMatchEntry{name: name, mayBeDir: true, isRegularFile: true})
	}
	if s.dirEntries == nil {
		s.dirEntries = make(map[string]map[string][]dirMatchEntry)
	}
	s.dirEntries[dir] = entries
	return entries, nil
}

func (s *rootDocSource) FindSiblingsCaseInsensitive(relPath string) ([]string, error) {
	slashed := filepath.ToSlash(relPath)
	dir, baseLower := path.Dir(slashed), asciiLower(path.Base(slashed))
	cands, err := findCaseInsensitivePathsInDirs(dir, baseLower, s.readDirCached)
	if err != nil {
		return nil, err
	}
	slices.Sort(cands)
	cands = slices.Compact(cands)
	out := make([]string, 0, len(cands))
	for _, cand := range cands {
		exists, err := s.Exists(cand)
		if err != nil {
			return nil, err
		}
		if exists {
			out = append(out, cand)
		}
	}
	return out, nil
}

func (s *rootDocSource) Size(relPath string) (int64, bool, error) {
	f, err := s.openSafe(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, false, nil
		}
		return 0, false, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return 0, false, err
	}
	return fi.Size(), true, nil
}

type gitIndexDocSource struct {
	ctx               context.Context
	repoRoot          string
	resolvedDir       string
	refPrefix         string // "" for staged index, or commit/tree ref such as "HEAD"
	cmdEnv            []string
	root              *security.SafeRoot
	worktreeOverrides map[string]struct{}

	repo       *gogit.Repository
	indexExact map[string]*index.Entry
	indexLower map[string][]*index.Entry
	refTree    *object.Tree
	dirPaths   map[string]map[string][]dirMatchEntry
}

func (s *gitIndexDocSource) gitBaseArgs(subArgs ...string) []string {
	args := make([]string, 0, len(subArgs)+16)
	args = append(args, security.SafeGitArgs(true)...)
	args = append(args, "-c", "safe.directory="+s.repoRoot)
	if s.resolvedDir != "" && s.resolvedDir != s.repoRoot {
		args = append(args, "-c", "safe.directory="+s.resolvedDir)
	}
	args = append(args, subArgs...)
	return args
}

func (s *gitIndexDocSource) checkCtx() error {
	if s.ctx != nil {
		return s.ctx.Err()
	}
	return nil
}

func (s *gitIndexDocSource) openRepo() (*gogit.Repository, error) {
	if err := s.checkCtx(); err != nil {
		return nil, err
	}
	if s.repo != nil {
		return s.repo, nil
	}
	repo, err := openGoGitRepo(s.repoRoot)
	if err != nil {
		return nil, err
	}
	s.repo = repo
	return repo, nil
}

func (s *gitIndexDocSource) loadIndex() error {
	if err := s.checkCtx(); err != nil {
		return err
	}
	if s.indexExact != nil {
		return nil
	}
	repo, err := s.openRepo()
	if err != nil {
		return err
	}
	idx, err := repo.Storer.Index()
	if err != nil {
		return err
	}
	if len(idx.Entries) > maxReleaseTreeEntries {
		return fmt.Errorf("git index exceeded max entries (%d)", maxReleaseTreeEntries)
	}
	exact := make(map[string]*index.Entry, len(idx.Entries))
	lower := make(map[string][]*index.Entry, len(idx.Entries))
	for _, entry := range idx.Entries {
		if err := s.checkCtx(); err != nil {
			return err
		}
		//Why: Match stage-0 regular-file blobs (100644/100755) only so symlinks (120000),
		// gitlinks (160000), and unmerged conflict stages (1..3) never satisfy doc checks.
		// Note: go-git's index.Merged constant is erroneously 1, whereas stage-0 entries
		// decode with entry.Stage == 0.
		if entry.Stage != 0 || !isRegularGoGitMode(entry.Mode) {
			continue
		}
		name := filepath.ToSlash(entry.Name)
		exact[name] = entry
		k := asciiLower(name)
		lower[k] = append(lower[k], entry)
	}
	for k := range lower {
		slices.SortFunc(lower[k], func(a, b *index.Entry) int {
			return strings.Compare(filepath.ToSlash(a.Name), filepath.ToSlash(b.Name))
		})
	}
	s.indexExact = exact
	s.indexLower = lower
	return nil
}

func (s *gitIndexDocSource) loadRefTree() (*object.Tree, error) {
	if err := s.checkCtx(); err != nil {
		return nil, err
	}
	if s.refTree != nil {
		return s.refTree, nil
	}
	repo, err := s.openRepo()
	if err != nil {
		return nil, err
	}
	hash, err := repo.ResolveRevision(plumbing.Revision(s.refPrefix))
	if err != nil {
		return nil, err
	}
	commit, err := repo.CommitObject(*hash)
	if err != nil {
		return nil, err
	}
	tree, err := commit.Tree()
	if err != nil {
		return nil, err
	}
	s.refTree = tree
	return tree, nil
}

func (s *gitIndexDocSource) resolveRegularHash(relPath string) (plumbing.Hash, bool, error) {
	slashed := filepath.ToSlash(relPath)
	if s.refPrefix == "" {
		if err := s.loadIndex(); err != nil {
			return plumbing.ZeroHash, false, err
		}
		entry, ok := s.indexExact[slashed]
		if !ok {
			return plumbing.ZeroHash, false, nil
		}
		return entry.Hash, true, nil
	}
	tree, err := s.loadRefTree()
	if err != nil {
		return plumbing.ZeroHash, false, err
	}
	entry, err := tree.FindEntry(slashed)
	if err != nil {
		if errors.Is(err, object.ErrEntryNotFound) || errors.Is(err, object.ErrDirectoryNotFound) {
			return plumbing.ZeroHash, false, nil
		}
		return plumbing.ZeroHash, false, err
	}
	if !isRegularGoGitMode(entry.Mode) {
		return plumbing.ZeroHash, false, nil
	}
	return entry.Hash, true, nil
}

func (s *gitIndexDocSource) Exists(relPath string) (bool, error) {
	if err := s.checkCtx(); err != nil {
		return false, err
	}
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Exists(relPath)
	}
	_, exists, err := s.resolveRegularHash(relPath)
	return exists, err
}

func (s *gitIndexDocSource) Size(relPath string) (int64, bool, error) {
	if err := s.checkCtx(); err != nil {
		return 0, false, err
	}
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Size(relPath)
	}
	hash, exists, err := s.resolveRegularHash(relPath)
	if err != nil || !exists {
		return 0, exists, err
	}
	blob, err := s.repo.BlobObject(hash)
	if err != nil {
		return 0, false, err
	}
	return blob.Size, true, nil
}

func (s *gitIndexDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	if err := s.checkCtx(); err != nil {
		return nil, false, err
	}
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).ReadPrefix(relPath, maxBytes)
	}
	hash, exists, err := s.resolveRegularHash(relPath)
	if err != nil || !exists {
		return nil, exists, err
	}
	data, err := readGoGitBlobPrefix(s.repo, hash, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (s *gitIndexDocSource) readRefDirCached(dir string) (map[string][]dirMatchEntry, error) {
	if err := s.checkCtx(); err != nil {
		return nil, err
	}
	if m, cached := s.dirPaths[dir]; cached {
		return m, nil
	}
	tree, err := s.loadRefTree()
	if err != nil {
		return nil, err
	}
	sub := tree
	if dir != "." {
		sub, err = tree.Tree(dir)
		if err != nil {
			if errors.Is(err, object.ErrDirectoryNotFound) || errors.Is(err, object.ErrEntryNotFound) {
				if s.dirPaths == nil {
					s.dirPaths = make(map[string]map[string][]dirMatchEntry)
				}
				s.dirPaths[dir] = nil
				return nil, nil
			}
			return nil, err
		}
	}
	if len(sub.Entries) > maxDocDirEntries {
		return nil, fmt.Errorf("git tree directory %q exceeded max entries (%d)", dir, maxDocDirEntries)
	}
	m := make(map[string][]dirMatchEntry, len(sub.Entries))
	for _, entry := range sub.Entries {
		lower := asciiLower(entry.Name)
		m[lower] = append(m[lower], dirMatchEntry{
			name:          entry.Name,
			mayBeDir:      entry.Mode == filemode.Dir,
			isRegularFile: isRegularGoGitMode(entry.Mode),
		})
	}
	for k := range m {
		slices.SortFunc(m[k], func(a, b dirMatchEntry) int {
			return strings.Compare(a.name, b.name)
		})
	}
	if s.dirPaths == nil {
		s.dirPaths = make(map[string]map[string][]dirMatchEntry)
	}
	s.dirPaths[dir] = m
	return m, nil
}

func (s *gitIndexDocSource) FindSiblingsCaseInsensitive(relPath string) ([]string, error) {
	slashed := filepath.ToSlash(relPath)
	lowerTarget := asciiLower(slashed)
	var out []string
	var needsExistCheck []string
	if s.refPrefix == "" {
		if err := s.loadIndex(); err != nil {
			return nil, err
		}
		for _, entry := range s.indexLower[lowerTarget] {
			name := filepath.ToSlash(entry.Name)
			if _, overridden := s.worktreeOverrides[name]; overridden {
				needsExistCheck = append(needsExistCheck, name)
				continue
			}
			out = append(out, name)
		}
	} else {
		dir, baseLower := path.Dir(slashed), asciiLower(path.Base(slashed))
		refMatches, err := findCaseInsensitivePathsInDirs(dir, baseLower, s.readRefDirCached)
		if err != nil {
			return nil, err
		}
		for _, cand := range refMatches {
			if _, overridden := s.worktreeOverrides[cand]; overridden {
				needsExistCheck = append(needsExistCheck, cand)
				continue
			}
			out = append(out, cand)
		}
	}
	for k := range s.worktreeOverrides {
		if kSlashed := filepath.ToSlash(k); asciiLower(kSlashed) == lowerTarget {
			needsExistCheck = append(needsExistCheck, kSlashed)
		}
	}
	slices.Sort(needsExistCheck)
	needsExistCheck = slices.Compact(needsExistCheck)
	for _, cand := range needsExistCheck {
		exists, err := s.Exists(cand)
		if err != nil {
			return nil, err
		}
		if exists {
			out = append(out, cand)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, nil
}

type cappedPrefixWriter struct {
	buf          bytes.Buffer
	maxBytes     int64
	reachedLimit bool
	onLimit      func()
}

func (w *cappedPrefixWriter) Write(p []byte) (int, error) {
	if w.reachedLimit {
		return len(p), nil
	}
	rem := w.maxBytes - int64(w.buf.Len())
	if rem <= 0 {
		w.reachedLimit = true
		if w.onLimit != nil {
			w.onLimit()
		}
		return len(p), nil
	}
	if int64(len(p)) >= rem {
		_, _ = w.buf.Write(p[:rem])
		w.reachedLimit = true
		if w.onLimit != nil {
			w.onLimit()
		}
		return len(p), nil
	}
	_, _ = w.buf.Write(p)
	return len(p), nil
}

func gitCLocaleEnv(base []string) []string {
	if len(base) == 0 {
		base = os.Environ()
	}
	filtered := make([]string, 0, len(base)+4)
	for _, entry := range security.StripAmbientGitRepoEnv(base) {
		k, _, _ := strings.Cut(entry, "=")
		switch strings.ToUpper(k) {
		case "LC_ALL", "LANG", "LANGUAGE", "LC_MESSAGES":
			continue
		}
		filtered = append(filtered, entry)
	}
	filtered = security.SetEnvPairs(filtered, security.SafeGitEnvPairs())
	return append(filtered, "LC_ALL=C", "LANG=C")
}
