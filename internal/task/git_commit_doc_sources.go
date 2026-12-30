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

type rootDocSource struct {
	root       *security.SafeRoot
	dirEntries map[string]map[string][]string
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

// Why: List directories exclusively through SafeRoot (O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK,
// bounded by maxDocDirEntries), sort entry names deterministically, and return EVERY
// case-insensitive match so duplicate casing variants cannot bypass parity checks and
// case-insensitive filesystems still report canonical on-disk casing.
func (s *rootDocSource) FindSiblingsCaseInsensitive(relPath string) ([]string, error) {
	slashed := filepath.ToSlash(relPath)
	dir, baseLower := path.Dir(slashed), strings.ToLower(path.Base(slashed))
	entries, cached := s.dirEntries[dir]
	if !cached {
		names, err := security.ReadDirNamesInRoot(s.root, dir, true, maxDocDirEntries)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		if err == nil {
			slices.Sort(names)
			entries = make(map[string][]string, len(names))
			for _, name := range names {
				lower := strings.ToLower(name)
				entries[lower] = append(entries[lower], name)
			}
		}
		if s.dirEntries == nil {
			s.dirEntries = make(map[string]map[string][]string)
		}
		s.dirEntries[dir] = entries
	}
	matches := entries[baseLower]
	if len(matches) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(matches))
	for _, name := range matches {
		cand := name
		if dir != "." {
			cand = dir + "/" + name
		}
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
	dirPaths          map[string]map[string][]string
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
	lowerTarget := strings.ToLower(slashed)
	var cands []string
	if s.refPrefix == "" {
		var err error
		cands, err = s.listGitPathsBounded("ls-files", "-z", "--", ":(icase,literal)"+slashed)
		if err != nil {
			return nil, err
		}
	} else {
		dir := path.Dir(slashed)
		m, cached := s.dirPaths[dir]
		if !cached {
			//Why: Pass --literal-pathspecs so glob/pathspec metacharacters in nested docs
			// directories (e.g., docs/[ab]/, docs/foo?bar/) are matched literally rather than
			// interpreted as pathspec globs that could miss siblings or cache unrelated dirs.
			subArgs := []string{"--literal-pathspecs", "ls-tree", "-z", "--name-only", s.refPrefix}
			if dir != "." {
				subArgs = append(subArgs, "--", dir+"/")
			}
			paths, err := s.listGitPathsBounded(subArgs...)
			if err != nil {
				return nil, err
			}
			m = make(map[string][]string, len(paths))
			for _, p := range paths {
				lower := strings.ToLower(p)
				m[lower] = append(m[lower], p)
			}
			if s.dirPaths == nil {
				s.dirPaths = make(map[string]map[string][]string)
			}
			s.dirPaths[dir] = m
		}
		cands = append(cands, m[lowerTarget]...)
	}
	for k := range s.worktreeOverrides {
		if slashed := filepath.ToSlash(k); strings.ToLower(slashed) == lowerTarget {
			cands = append(cands, slashed)
		}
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
