package task

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// bilingualSiblingCandidates returns expected paired language sibling paths for
// README.md <-> README.zh-CN.md, docs/<x>.md <-> docs/<x>.zh-CN.md / docs/<x>.en.md.
func bilingualSiblingCandidates(relPath string) []string {
	slashed := filepath.ToSlash(relPath)
	lower := strings.ToLower(slashed)
	switch lower {
	case "readme.md":
		return []string{"README.zh-CN.md"}
	case "readme.zh-cn.md":
		return []string{"README.md"}
	}
	if !strings.HasPrefix(lower, "docs/") || !strings.HasSuffix(lower, ".md") {
		return nil
	}
	switch {
	case strings.HasSuffix(lower, ".zh-cn.md"):
		return []string{slashed[:len(slashed)-len(".zh-CN.md")] + ".md"}
	case strings.HasSuffix(lower, ".en.md"):
		return []string{slashed[:len(slashed)-len(".en.md")] + ".md"}
	default:
		base := slashed[:len(slashed)-len(".md")]
		return []string{base + ".zh-CN.md", base + ".en.md"}
	}
}

func isBilingualMarkdownPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	if lower == "readme.md" || lower == "readme.zh-cn.md" {
		return true
	}
	return strings.HasPrefix(lower, "docs/") && strings.HasSuffix(lower, ".md")
}

type commitDocSource interface {
	Exists(relPath string) (bool, error)
	ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error)
}

type caseInsensitiveSiblingFinder interface {
	FindSiblingCaseInsensitive(relPath string) (string, bool, error)
}

const maxDocDirEntries = 10000

type dirEntryIndex struct {
	exact map[string]struct{}
	lower map[string]string
}

type rootDocSource struct {
	root       *security.SafeRoot
	dirEntries map[string]dirEntryIndex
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
// bounded by maxDocDirEntries) and cache exact+lower maps per dir so symlink/FIFO parent
// dirs fail closed, repeated probes stay O(1), exact-case siblings win over case-collisions,
// and case-insensitive filesystems still report canonical on-disk casing.
func (s *rootDocSource) FindSiblingCaseInsensitive(relPath string) (string, bool, error) {
	slashed := filepath.ToSlash(relPath)
	dir, base := path.Dir(slashed), path.Base(slashed)
	idx, cached := s.dirEntries[dir]
	if !cached {
		names, err := security.ReadDirNamesInRoot(s.root, dir, true, maxDocDirEntries)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", false, err
		}
		if err == nil {
			idx = dirEntryIndex{exact: make(map[string]struct{}, len(names)), lower: make(map[string]string, len(names))}
			for _, name := range names {
				idx.exact[name] = struct{}{}
				if lower := strings.ToLower(name); idx.lower[lower] == "" {
					idx.lower[lower] = name
				}
			}
		}
		if s.dirEntries == nil {
			s.dirEntries = make(map[string]dirEntryIndex)
		}
		s.dirEntries[dir] = idx
	}
	actualName := base
	if _, ok := idx.exact[base]; !ok {
		var found bool
		actualName, found = idx.lower[strings.ToLower(base)]
		if !found {
			return "", false, nil
		}
	}
	candidate := actualName
	if dir != "." {
		candidate = dir + "/" + actualName
	}
	exists, err := s.Exists(candidate)
	return candidate, exists, err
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
	lowerPathsLoaded  bool
	lowerPaths        map[string]string
}

func (s *gitIndexDocSource) objectSpec(relPath string) string {
	if s.refPrefix != "" {
		return s.refPrefix + ":" + relPath
	}
	return ":" + relPath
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
func (s *gitIndexDocSource) statObject(relPath string) (int64, bool, error) {
	spec := s.objectSpec(relPath)
	if strings.ContainsAny(spec, "\r\n\x00") {
		return 0, false, fmt.Errorf("invalid git object spec %q: contains control character", relPath)
	}
	cmd := exec.Command("git", s.gitBaseArgs("cat-file", "--batch-check=%(objecttype)\t%(objectsize)")...)
	cmd.Dir = s.repoRoot
	cmd.Env = gitCLocaleEnv(s.cmdEnv)
	cmd.Stdin = strings.NewReader(spec + "\n")
	out, err := procutil.OutputWithContext(s.ctx, cmd)
	if err != nil {
		if s.ctx != nil && s.ctx.Err() != nil {
			return 0, false, s.ctx.Err()
		}
		return 0, false, fmt.Errorf("git cat-file --batch-check %q: %w", relPath, err)
	}
	line := strings.TrimRight(string(out), "\r\n")
	if line == spec+" missing" {
		return 0, false, nil
	}
	objType, sizeStr, ok := strings.Cut(line, "\t")
	if !ok || objType == "" {
		return 0, false, fmt.Errorf("unexpected git cat-file --batch-check %q output %q", relPath, line)
	}
	n, parseErr := strconv.ParseInt(sizeStr, 10, 64)
	if parseErr != nil {
		return 0, false, fmt.Errorf("parse git cat-file --batch-check %q size %q: %w", relPath, sizeStr, parseErr)
	}
	return n, true, nil
}

func (s *gitIndexDocSource) Exists(relPath string) (bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Exists(relPath)
	}
	_, exists, err := s.statObject(relPath)
	return exists, err
}

func (s *gitIndexDocSource) loadLowerPathMap() (map[string]string, error) {
	if s.lowerPathsLoaded {
		return s.lowerPaths, nil
	}
	subArgs := []string{"ls-files", "-z"}
	if s.refPrefix != "" {
		subArgs = []string{"ls-tree", "-r", "-z", "--name-only", s.refPrefix}
	}
	paths, err := gitNameOnlyListInDir(s.ctx, s.repoRoot, s.resolvedDir, s.repoRoot, s.cmdEnv, subArgs)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(paths))
	for _, p := range paths {
		slashed := filepath.ToSlash(p)
		if lower := strings.ToLower(slashed); m[lower] == "" {
			m[lower] = slashed
		}
	}
	s.lowerPaths = m
	s.lowerPathsLoaded = true
	return m, nil
}

// Why: Mirror release-policy's lowerTreeMap semantics in commit-policy parity checks so
// mixed-case/lowercase sibling pairs (e.g., readme.md + readme.zh-cn.md, docs/Guide.MD +
// docs/Guide.ZH-CN.MD) cannot bypass parity on case-sensitive repositories.
func (s *gitIndexDocSource) FindSiblingCaseInsensitive(relPath string) (string, bool, error) {
	if exists, err := s.Exists(relPath); err != nil || exists {
		return relPath, exists, err
	}
	lowerTarget := strings.ToLower(filepath.ToSlash(relPath))
	if len(s.worktreeOverrides) > 0 {
		for k := range s.worktreeOverrides {
			if strings.ToLower(filepath.ToSlash(k)) == lowerTarget {
				exists, err := (&rootDocSource{root: s.root}).Exists(k)
				return k, exists, err
			}
		}
	}
	m, err := s.loadLowerPathMap()
	if err != nil {
		return "", false, err
	}
	actual, ok := m[lowerTarget]
	if !ok {
		return "", false, nil
	}
	exists, err := s.Exists(actual)
	return actual, exists, err
}

func (s *gitIndexDocSource) Size(relPath string) (int64, bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Size(relPath)
	}
	return s.statObject(relPath)
}

func (s *gitIndexDocSource) ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).ReadPrefix(relPath, maxBytes)
	}
	exists, err := s.Exists(relPath)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		return nil, false, nil
	}
	data, err := s.readBlobPrefix(relPath, maxBytes)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func (s *gitIndexDocSource) readBlobPrefix(relPath string, maxBytes int64) ([]byte, error) {
	readCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	cmd := exec.Command("git", s.gitBaseArgs("cat-file", "blob", s.objectSpec(relPath))...)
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

func checkTopRelativeMarkdownLinks(src commitDocSource, relPath string) ([]string, error) {
	_, broken, err := inspectTopRelativeMarkdownLinks(src, relPath)
	return broken, err
}

func inspectTopRelativeMarkdownLinks(src commitDocSource, relPath string) ([]string, []string, error) {
	data, exists, err := src.ReadPrefix(relPath, 64*1024)
	if err != nil {
		return nil, nil, err
	}
	if !exists {
		return nil, nil, nil
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	//Why: data is already bounded to a 64 KiB prefix by ReadPrefix; size the scanner buffer to
	// len(data)+1 and check scanner.Err() so a long first line (>64 KiB) cannot trigger
	// bufio.ErrTooLong and silently bypass bilingual top-of-file link verification.
	maxTok := len(data) + 1
	if maxTok < 64*1024 {
		maxTok = 64 * 1024
	}
	scanner.Buffer(make([]byte, 0, maxTok), maxTok)
	dir := path.Dir(relPath)
	var validTargets []string
	var broken []string
	lineNum := 0
	for scanner.Scan() && lineNum < bilingualLinkScanLines {
		lineNum++
		for _, rawTarget := range extractMarkdownLinkTargets(scanner.Text()) {
			rawTarget = strings.TrimSpace(rawTarget)
			if rawTarget == "" ||
				strings.HasPrefix(rawTarget, "http://") ||
				strings.HasPrefix(rawTarget, "https://") ||
				strings.HasPrefix(rawTarget, "mailto:") ||
				strings.HasPrefix(rawTarget, "#") {
				continue
			}
			// Strip optional #fragment and ?query before checking suffix/path.
			if hashIdx := strings.IndexByte(rawTarget, '#'); hashIdx >= 0 {
				rawTarget = rawTarget[:hashIdx]
			}
			if queryIdx := strings.IndexByte(rawTarget, '?'); queryIdx >= 0 {
				rawTarget = rawTarget[:queryIdx]
			}
			if !strings.HasSuffix(strings.ToLower(rawTarget), ".md") {
				continue
			}
			//Why: Reject root-absolute markdown links before path.Join(dir, rawTarget)
			// because path.Join("docs", "/README.md") silently resolves to "docs/README.md".
			if strings.HasPrefix(rawTarget, "/") {
				broken = append(broken, rawTarget)
				continue
			}
			var resolved string
			if dir == "." || dir == "" {
				resolved = path.Clean(rawTarget)
			} else {
				resolved = path.Clean(path.Join(dir, rawTarget))
			}
			if strings.HasPrefix(resolved, "../") || resolved == ".." || strings.HasPrefix(resolved, "/") {
				broken = append(broken, rawTarget)
				continue
			}
			exists, existsErr := src.Exists(resolved)
			if existsErr != nil {
				return nil, nil, fmt.Errorf("check link target %q in %s: %w", rawTarget, relPath, existsErr)
			}
			if !exists {
				broken = append(broken, rawTarget)
			} else {
				validTargets = append(validTargets, resolved)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, nil, fmt.Errorf("scan markdown links in %s: %w", relPath, err)
	}
	return validTargets, broken, nil
}

// extractMarkdownLinkTargets extracts CommonMark inline link destinations on a
// single line using github.com/yuin/goldmark's AST parser instead of hand-rolled
// backtick/angle-bracket/escape scanning.
func extractMarkdownLinkTargets(line string) []string {
	doc := goldmark.DefaultParser().Parse(text.NewReader([]byte(line)))
	var targets []string
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if entering && n.Kind() == ast.KindLink {
			link := n.(*ast.Link)
			if len(link.Destination) > 0 {
				targets = append(targets, string(util.UnescapePunctuations(link.Destination)))
			}
		}
		return ast.WalkContinue, nil
	})
	return targets
}

func checkBilingualDocsOnFiles(repoRoot string, files []string, policy GitCommitPolicy, project string) error {
	if len(files) == 0 {
		return nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	root, err := security.OpenSafeRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("git commit policy gate: open repo root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fileSet := make(map[string]struct{}, len(files))
	for _, f := range files {
		fileSet[f] = struct{}{}
	}
	return checkBilingualDocsWithSource(&rootDocSource{root: root}, files, fileSet, eff)
}

func checkBilingualDocsOnRef(ctx context.Context, repoRoot, resolvedDir string, cmdEnv []string, ref string, files []string, policy GitCommitPolicy, project string) error {
	if len(files) == 0 {
		return nil
	}
	eff := resolveEffectiveGitCommitPolicy(policy, project)
	fileSet := make(map[string]struct{}, len(files))
	for _, f := range files {
		fileSet[f] = struct{}{}
	}
	src := &gitIndexDocSource{
		ctx:         ctx,
		repoRoot:    repoRoot,
		resolvedDir: resolvedDir,
		refPrefix:   ref,
		cmdEnv:      cmdEnv,
	}
	return checkBilingualDocsWithSource(src, files, fileSet, eff)
}

func findExistingSibling(src commitDocSource, sib string) (string, bool, error) {
	if ci, ok := src.(caseInsensitiveSiblingFinder); ok {
		return ci.FindSiblingCaseInsensitive(sib)
	}
	exists, err := src.Exists(sib)
	return sib, exists, err
}

func checkBilingualDocsWithSource(src commitDocSource, files []string, fileSet map[string]struct{}, eff effectiveGitCommitPolicy) error {
	// 5. Bilingual document parity check.
	if eff.requireBilingualParity {
		var missing []string
		for _, f := range files {
			siblings := bilingualSiblingCandidates(f)
			for _, sib := range siblings {
				if _, alreadyIncluded := fileSet[sib]; alreadyIncluded {
					continue
				}
				actualSib, exists, existsErr := findExistingSibling(src, sib)
				if existsErr != nil {
					return fmt.Errorf("git commit policy gate: inspect sibling %q: %w", sib, existsErr)
				}
				if !exists {
					continue
				}
				if _, alreadyIncluded := fileSet[actualSib]; alreadyIncluded {
					continue
				}
				missing = append(missing, fmt.Sprintf("%s (missing paired sibling %s)", f, actualSib))
			}
		}
		if len(missing) > 0 {
			return fmt.Errorf("git commit policy gate blocked commit: bilingual documentation must be updated in pairs: %s", strings.Join(missing, "; "))
		}
	}

	// 6. Bilingual top-of-file language switch relative link check.
	if eff.checkBilingualLinks {
		var broken []string
		for _, f := range files {
			if !isBilingualMarkdownPath(f) {
				continue
			}
			// Skip deleted files.
			exists, existsErr := src.Exists(f)
			if existsErr != nil {
				return fmt.Errorf("git commit policy gate: inspect %q: %w", f, existsErr)
			}
			if !exists {
				continue
			}
			badLinks, linkErr := checkTopRelativeMarkdownLinks(src, f)
			if linkErr != nil {
				return fmt.Errorf("git commit policy gate: check links in %q: %w", f, linkErr)
			}
			for _, bl := range badLinks {
				broken = append(broken, fmt.Sprintf("%s -> %s", f, bl))
			}
		}
		if len(broken) > 0 {
			return fmt.Errorf("git commit policy gate blocked commit: broken top-of-file relative markdown links: %s", strings.Join(broken, "; "))
		}
	}
	return nil
}
