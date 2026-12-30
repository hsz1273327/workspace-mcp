package task

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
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
	maxGitListBytes  = 4 << 20
)

var (
	maxDocDirProbes      = 256
	maxDocSiblingMatches = maxDocDirEntries
)

// asciiLower folds only ASCII A-Z to a-z so worktree, ref, and worktree-override
// comparisons match git's `:(icase,literal)` semantics under LC_ALL=C.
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
			if _, dirErr := security.ReadDirNamesInRoot(s.root, relPath, true, 1); dirErr == nil || strings.Contains(dirErr.Error(), "exceeds max entries") {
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
//
// Why: Matching directory components as well as filenames with ASCII-only folding aligns
// worktree and ref sources with git index :(icase,literal) under LC_ALL=C while bounding
// total directory probes and accumulated matches fail-closed on adversarial repos.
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
		//Why: Skip absent paths or regular files encountered while probing case-variant
		// directory candidates, while failing closed on symlinks (ErrPathPolicyBlocked),
		// entry-cap overflows, or permission errors.
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, security.ErrPathInvalidInput) {
			if s.dirEntries == nil {
				s.dirEntries = make(map[string]map[string][]dirMatchEntry)
			}
			s.dirEntries[dir] = nil
			return nil, nil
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

// Why: List directories exclusively through SafeRoot (O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK,
// bounded by maxDocDirEntries), resolve directory segments and filenames with ASCII-only
// case folding, and return EVERY regular-file match in deterministic sorted order.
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
	refPrefix         string // "" for staged index (:<path>), or commit/tree ref such as "HEAD" (<ref>:<path>)
	cmdEnv            []string
	root              *security.SafeRoot
	worktreeOverrides map[string]struct{}
	dirPaths          map[string]map[string][]dirMatchEntry
}

func isRegularGitFileMode(mode string) bool {
	return mode == "100644" || mode == "100755"
}

// resolveRegularBlobOID resolves a staged index or ref path to its regular-file blob OID,
// rejecting symlinks (120000), directories/trees (040000), and gitlinks (160000).
//
// Why: `git cat-file --batch-check` reports type "blob" for symlinks too, and raw `:<path>`
// specs are ambiguous for root names like `0:foo.md`. Resolving mode + OID via `--literal-pathspecs`
// `ls-files --stage` / `ls-tree` enforces regular-file parity with rootDocSource(RegularOnly)
// and ensures cat-file only ever receives an exact blob OID.
func (s *gitIndexDocSource) resolveRegularBlobOID(relPath string) (string, bool, error) {
	slashed := filepath.ToSlash(relPath)
	if strings.ContainsAny(slashed, "\r\n\x00") {
		return "", false, fmt.Errorf("invalid git path %q: contains control character", relPath)
	}
	if s.refPrefix == "" {
		entries, err := s.listGitPathsBounded("--literal-pathspecs", "ls-files", "--stage", "-z", "--", slashed)
		if err != nil {
			return "", false, fmt.Errorf("git ls-files --stage %q: %w", relPath, err)
		}
		for _, entry := range entries {
			meta, p, ok := strings.Cut(entry, "\t")
			if !ok || p != slashed {
				continue
			}
			fields := strings.Fields(meta)
			if len(fields) != 3 {
				return "", false, fmt.Errorf("unexpected git ls-files --stage entry %q", entry)
			}
			mode, oid, stage := fields[0], fields[1], fields[2]
			if stage != "0" {
				continue
			}
			if !isRegularGitFileMode(mode) {
				return "", false, nil
			}
			return oid, true, nil
		}
		return "", false, nil
	}
	entries, err := s.listGitPathsBounded("--literal-pathspecs", "ls-tree", "-z", s.refPrefix, "--", slashed)
	if err != nil {
		return "", false, fmt.Errorf("git ls-tree %q %q: %w", s.refPrefix, relPath, err)
	}
	for _, entry := range entries {
		meta, p, ok := strings.Cut(entry, "\t")
		if !ok || p != slashed {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			return "", false, fmt.Errorf("unexpected git ls-tree entry %q", entry)
		}
		mode, objType, oid := fields[0], fields[1], fields[2]
		if objType != "blob" || !isRegularGitFileMode(mode) {
			return "", false, nil
		}
		return oid, true, nil
	}
	return "", false, nil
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

func gitCLocaleEnv(base []string) []string {
	if len(base) == 0 {
		base = os.Environ()
	}
	out := make([]string, 0, len(base)+4)
	for _, kv := range base {
		if strings.HasPrefix(kv, "LC_ALL=") ||
			strings.HasPrefix(kv, "LC_MESSAGES=") ||
			strings.HasPrefix(kv, "LANGUAGE=") ||
			strings.HasPrefix(kv, "GIT_NO_REPLACE_OBJECTS=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "LC_ALL=C", "LC_MESSAGES=C", "LANGUAGE=C", "GIT_NO_REPLACE_OBJECTS=1")
}

// statObject queries object existence and byte size via `git cat-file --batch-check`.
//
// Why: `cat-file -e/-s` emits localized stderr under non-C locales, causing substring
// matching on stderr to misclassify missing/deleted index paths as fatal errors and
// hard-block legitimate `git rm` commits. `--batch-check` is a plumbing protocol that
// exits 0 and prints `<spec> missing` on stdout regardless of locale; we also force C
// locale as defense-in-depth.
func (s *gitIndexDocSource) statObject(relPath string) (int64, string, bool, error) {
	oid, ok, err := s.resolveRegularBlobOID(relPath)
	if err != nil || !ok {
		return 0, "", false, err
	}
	cmd := exec.Command("git", s.gitBaseArgs("cat-file", "--batch-check=%(objecttype)\t%(objectsize)")...)
	cmd.Dir = s.repoRoot
	cmd.Env = gitCLocaleEnv(s.cmdEnv)
	cmd.Stdin = strings.NewReader(oid + "\n")
	out, err := procutil.OutputWithContext(s.ctx, cmd)
	if err != nil {
		if s.ctx != nil && s.ctx.Err() != nil {
			return 0, "", false, s.ctx.Err()
		}
		return 0, "", false, fmt.Errorf("git cat-file --batch-check %q: %w", relPath, err)
	}
	line := strings.TrimRight(string(out), "\r\n")
	if line == oid+" missing" {
		return 0, "", false, nil
	}
	objType, sizeStr, ok := strings.Cut(line, "\t")
	if !ok || objType == "" {
		return 0, "", false, fmt.Errorf("unexpected git cat-file --batch-check %q output %q", relPath, line)
	}
	if objType != "blob" {
		return 0, "", false, nil
	}
	n, parseErr := strconv.ParseInt(sizeStr, 10, 64)
	if parseErr != nil {
		return 0, "", false, fmt.Errorf("parse git cat-file --batch-check %q size %q: %w", relPath, sizeStr, parseErr)
	}
	return n, oid, true, nil
}

func (s *gitIndexDocSource) Exists(relPath string) (bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Exists(relPath)
	}
	_, _, exists, err := s.statObject(relPath)
	return exists, err
}

func (s *gitIndexDocSource) listGitPathsBounded(subArgs ...string) ([]string, error) {
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	readCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()
	cmd := exec.Command("git", s.gitBaseArgs(subArgs...)...)
	cmd.Dir = s.repoRoot
	cmd.Env = gitCLocaleEnv(s.cmdEnv)
	stdoutBuf := &cappedPrefixWriter{maxBytes: maxGitListBytes, onLimit: cancel}
	cmd.Stdout = stdoutBuf
	waitErr := procutil.RunWithContext(readCtx, cmd)
	if s.ctx != nil && s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	if stdoutBuf.reachedLimit {
		return nil, fmt.Errorf("git path listing exceeded %d byte cap", maxGitListBytes)
	}
	if waitErr != nil {
		return nil, waitErr
	}
	raw := bytes.Split(stdoutBuf.buf.Bytes(), []byte{0})
	paths := make([]string, 0, len(raw))
	for _, entry := range raw {
		if len(entry) == 0 {
			continue
		}
		paths = append(paths, filepath.ToSlash(string(entry)))
		if len(paths) > maxDocDirEntries {
			return nil, fmt.Errorf("git path listing exceeded max entries (%d)", maxDocDirEntries)
		}
	}
	return paths, nil
}

// Why: Scope git path lookups to the target sibling (:(icase,literal) on index; single-dir
// non-recursive ls-tree cached per dir on refs) with strict byte/entry caps so commit-policy
// checks never perform an unbounded full-repository scan while still enumerating every
// case-colliding sibling deterministically.
func (s *gitIndexDocSource) FindSiblingsCaseInsensitive(relPath string) ([]string, error) {
	slashed := filepath.ToSlash(relPath)
	lowerTarget := asciiLower(slashed)
	var out []string
	var needsExistCheck []string
	if s.refPrefix == "" {
		cands, err := s.listGitPathsBounded("ls-files", "-z", "--", ":(icase,literal)"+slashed)
		if err != nil {
			return nil, err
		}
		needsExistCheck = append(needsExistCheck, cands...)
	} else {
		dir, baseLower := path.Dir(slashed), asciiLower(path.Base(slashed))
		//Why: readRefDirCached parses mode/type directly from ls-tree -z and filters
		// regular-file blobs (100644/100755) in memory, avoiding per-candidate git spawns.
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

func (s *gitIndexDocSource) readRefDirCached(dir string) (map[string][]dirMatchEntry, error) {
	if m, cached := s.dirPaths[dir]; cached {
		return m, nil
	}
	//Why: Pass --literal-pathspecs and parse full `ls-tree -z` metadata (<mode> <type> <oid>\t<path>)
	// so glob metacharacters in nested docs directories are matched literally, intermediate
	// segments descend only into tree entries, and leaf regular-file filtering happens in memory.
	subArgs := []string{"--literal-pathspecs", "ls-tree", "-z", s.refPrefix}
	if dir != "." {
		subArgs = append(subArgs, "--", dir+"/")
	}
	rawEntries, err := s.listGitPathsBounded(subArgs...)
	if err != nil {
		return nil, err
	}
	prefix := ""
	if dir != "." {
		prefix = dir + "/"
	}
	m := make(map[string][]dirMatchEntry, len(rawEntries))
	for _, raw := range rawEntries {
		meta, pathPart, ok := strings.Cut(raw, "\t")
		if !ok {
			return nil, fmt.Errorf("unexpected git ls-tree entry %q", raw)
		}
		fields := strings.Fields(meta)
		if len(fields) != 3 {
			return nil, fmt.Errorf("unexpected git ls-tree metadata %q", meta)
		}
		mode, objType := fields[0], fields[1]
		name := strings.TrimPrefix(filepath.ToSlash(pathPart), prefix)
		if name == "" || strings.Contains(name, "/") {
			continue
		}
		lower := asciiLower(name)
		m[lower] = append(m[lower], dirMatchEntry{
			name:          name,
			mayBeDir:      objType == "tree",
			isRegularFile: objType == "blob" && isRegularGitFileMode(mode),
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

func (s *gitIndexDocSource) Size(relPath string) (int64, bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Size(relPath)
	}
	n, _, exists, err := s.statObject(relPath)
	return n, exists, err
}

func (s *gitIndexDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).ReadPrefix(relPath, maxBytes)
	}
	_, oid, exists, err := s.statObject(relPath)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	data, err := s.readBlobPrefixByOID(oid, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (s *gitIndexDocSource) readBlobPrefixByOID(oid string, maxBytes int64) ([]byte, error) {
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	readCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()
	cmd := exec.Command("git", s.gitBaseArgs("cat-file", "blob", oid)...)
	cmd.Dir = s.repoRoot
	cmd.Env = gitCLocaleEnv(s.cmdEnv)
	//Why: Route stdout through a capped io.Writer with RunWithContext instead of
	// io.ReadAll(StdoutPipe) before cmd.Wait so cancellation/WaitDelay cannot hang
	// if a descendant inherits stdout.
	stdoutBuf := &cappedPrefixWriter{
		maxBytes: maxBytes,
		onLimit:  cancel,
	}
	cmd.Stdout = stdoutBuf
	waitErr := procutil.RunWithContext(readCtx, cmd)
	if s.ctx != nil && s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	if waitErr != nil && !stdoutBuf.reachedLimit {
		return nil, waitErr
	}
	return stdoutBuf.buf.Bytes(), nil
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

// Why: Align the batched `git cat-file --batch` stream cap (256 MiB) above the aggregate
// release prefix budget (maxReleaseBilingualDocs=2000 * 64 KiB = 128 MiB) with headroom
// for full markdown bodies streamed before prefix truncation while still failing closed.
var maxReleaseBatchStreamBytes int64 = 256 << 20

const (
	batchStateHeader = iota
	batchStateBody
	batchStateTrailNL
)

type batchBlobPrefixWriter struct {
	maxPrefixBytes int64
	maxTotalBytes  int64
	totalBytes     int64
	state          int
	headerBuf      bytes.Buffer
	curOID         string
	remaining      int64
	curBuf         []byte
	prefixes       map[string][]byte
	err            error
	onAbort        func()
}

func (w *batchBlobPrefixWriter) fail(err error) {
	if w.err == nil {
		w.err = err
		if w.onAbort != nil {
			w.onAbort()
		}
	}
}

func (w *batchBlobPrefixWriter) Write(p []byte) (int, error) {
	n := len(p)
	if w.err != nil {
		return n, nil
	}
	w.totalBytes += int64(n)
	if w.maxTotalBytes > 0 && w.totalBytes > w.maxTotalBytes {
		w.fail(fmt.Errorf("git cat-file --batch stream exceeded %d byte cap", w.maxTotalBytes))
		return n, nil
	}
	for len(p) > 0 && w.err == nil {
		switch w.state {
		case batchStateHeader:
			nl := bytes.IndexByte(p, '\n')
			if nl < 0 {
				if w.headerBuf.Len()+len(p) > 512 {
					w.fail(fmt.Errorf("git cat-file --batch header line exceeded limit"))
					return n, nil
				}
				_, _ = w.headerBuf.Write(p)
				return n, nil
			}
			if w.headerBuf.Len()+nl > 512 {
				w.fail(fmt.Errorf("git cat-file --batch header line exceeded limit"))
				return n, nil
			}
			_, _ = w.headerBuf.Write(p[:nl])
			p = p[nl+1:]
			line := w.headerBuf.String()
			w.headerBuf.Reset()
			fields := strings.Fields(line)
			if len(fields) != 3 || fields[1] != "blob" {
				w.fail(fmt.Errorf("git cat-file --batch unexpected header %q", line))
				return n, nil
			}
			sz, err := strconv.ParseInt(fields[2], 10, 64)
			if err != nil || sz < 0 {
				w.fail(fmt.Errorf("git cat-file --batch invalid size in header %q", line))
				return n, nil
			}
			w.curOID = fields[0]
			w.remaining = sz
			w.curBuf = w.curBuf[:0]
			if sz == 0 {
				w.prefixes[w.curOID] = []byte{}
				w.state = batchStateTrailNL
			} else {
				w.state = batchStateBody
			}
		case batchStateBody:
			take := int64(len(p))
			if take > w.remaining {
				take = w.remaining
			}
			need := w.maxPrefixBytes - int64(len(w.curBuf))
			if need > 0 {
				cp := take
				if cp > need {
					cp = need
				}
				w.curBuf = append(w.curBuf, p[:cp]...)
			}
			p = p[take:]
			w.remaining -= take
			if w.remaining == 0 {
				w.prefixes[w.curOID] = append([]byte(nil), w.curBuf...)
				w.curBuf = w.curBuf[:0]
				w.state = batchStateTrailNL
			}
		case batchStateTrailNL:
			if p[0] != '\n' {
				w.fail(fmt.Errorf("git cat-file --batch missing trailing newline for %s", w.curOID))
				return n, nil
			}
			p = p[1:]
			w.state = batchStateHeader
		}
	}
	return n, nil
}

// batchReadBlobPrefixes reads up to maxPrefixBytes from each unique blob OID in a single
// `git cat-file --batch` invocation, streaming stdout through batchBlobPrefixWriter so
// full-tree release checks avoid spawning one git subprocess per markdown document.
func (s *gitIndexDocSource) batchReadBlobPrefixes(oids []string, maxPrefixBytes int64) (map[string][]byte, error) {
	unique := slices.Clone(oids)
	slices.Sort(unique)
	unique = slices.Compact(unique)
	if len(unique) == 0 {
		return map[string][]byte{}, nil
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	readCtx, cancel := context.WithCancel(baseCtx)
	defer cancel()
	cmd := exec.Command("git", s.gitBaseArgs("cat-file", "--batch")...)
	cmd.Dir = s.repoRoot
	cmd.Env = gitCLocaleEnv(s.cmdEnv)
	cmd.Stdin = strings.NewReader(strings.Join(unique, "\n") + "\n")
	w := &batchBlobPrefixWriter{
		maxPrefixBytes: maxPrefixBytes,
		maxTotalBytes:  maxReleaseBatchStreamBytes,
		prefixes:       make(map[string][]byte, len(unique)),
		onAbort:        cancel,
	}
	cmd.Stdout = w
	waitErr := procutil.RunWithContext(readCtx, cmd)
	if s.ctx != nil && s.ctx.Err() != nil {
		return nil, s.ctx.Err()
	}
	if w.err != nil {
		return nil, w.err
	}
	if waitErr != nil {
		return nil, waitErr
	}
	if w.state != batchStateHeader || w.headerBuf.Len() != 0 {
		return nil, fmt.Errorf("git cat-file --batch returned truncated output")
	}
	for _, oid := range unique {
		if _, ok := w.prefixes[oid]; !ok {
			return nil, fmt.Errorf("git cat-file --batch missing object %s", oid)
		}
	}
	return w.prefixes, nil
}
