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
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// bilingualSiblingCandidates returns expected paired language sibling paths for
// README.md <-> README.zh-CN.md, docs/<x>.md <-> docs/<x>.zh-CN.md / docs/<x>.en.md.
func bilingualSiblingCandidates(relPath string) []string {
	slashed := filepath.ToSlash(relPath)
	switch slashed {
	case "README.md":
		return []string{"README.zh-CN.md"}
	case "README.zh-CN.md":
		return []string{"README.md"}
	}
	if !strings.HasPrefix(slashed, "docs/") || !strings.HasSuffix(slashed, ".md") {
		return nil
	}
	switch {
	case strings.HasSuffix(slashed, ".zh-CN.md"):
		return []string{strings.TrimSuffix(slashed, ".zh-CN.md") + ".md"}
	case strings.HasSuffix(slashed, ".en.md"):
		return []string{strings.TrimSuffix(slashed, ".en.md") + ".md"}
	default:
		base := strings.TrimSuffix(slashed, ".md")
		return []string{base + ".zh-CN.md", base + ".en.md"}
	}
}

func isBilingualMarkdownPath(relPath string) bool {
	slashed := filepath.ToSlash(relPath)
	if slashed == "README.md" || slashed == "README.zh-CN.md" {
		return true
	}
	return strings.HasPrefix(slashed, "docs/") && strings.HasSuffix(slashed, ".md")
}

type commitDocSource interface {
	Exists(relPath string) (bool, error)
	ReadPrefix(relPath string, maxBytes int64) ([]byte, bool, error)
}

type rootDocSource struct {
	root *security.SafeRoot
}

func (s *rootDocSource) Exists(relPath string) (bool, error) {
	f, err := security.OpenReadOnlyInRoot(s.root, relPath, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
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
	f, err := security.OpenReadOnlyInRoot(s.root, relPath, security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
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

type gitIndexDocSource struct {
	ctx               context.Context
	repoRoot          string
	resolvedDir       string
	refPrefix         string // "" for staged index (:<path>), or commit/tree ref such as "HEAD" (<ref>:<path>)
	cmdEnv            []string
	root              *security.SafeRoot
	worktreeOverrides map[string]struct{}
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

func (s *gitIndexDocSource) Exists(relPath string) (bool, error) {
	if _, ok := s.worktreeOverrides[relPath]; ok {
		return (&rootDocSource{root: s.root}).Exists(relPath)
	}
	cmd := exec.CommandContext(s.ctx, "git", s.gitBaseArgs("cat-file", "-e", s.objectSpec(relPath))...)
	cmd.Dir = s.repoRoot
	cmd.Env = s.cmdEnv
	_, err := procutil.OutputWithContext(s.ctx, cmd)
	if err == nil {
		return true, nil
	}
	if s.ctx != nil && s.ctx.Err() != nil {
		return false, s.ctx.Err()
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		stderr := strings.ToLower(strings.TrimSpace(string(exitErr.Stderr)))
		if strings.Contains(stderr, "does not exist") ||
			strings.Contains(stderr, "not a valid object name") ||
			strings.Contains(stderr, "exists on disk, but not in") ||
			(exitErr.ExitCode() == 1 && stderr == "") {
			return false, nil
		}
	}
	return false, fmt.Errorf("git cat-file -e %q: %w", relPath, err)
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
	readCtx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	cmd := exec.CommandContext(readCtx, "git", s.gitBaseArgs("cat-file", "blob", s.objectSpec(relPath))...)
	cmd.Dir = s.repoRoot
	cmd.Env = s.cmdEnv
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
		return nil, false, s.ctx.Err()
	}
	if waitErr != nil && !stdoutBuf.reachedLimit {
		return nil, false, waitErr
	}
	return stdoutBuf.buf.Bytes(), true, nil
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
	data, exists, err := src.ReadPrefix(relPath, 64*1024)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, nil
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
				return nil, fmt.Errorf("check link target %q in %s: %w", rawTarget, relPath, existsErr)
			}
			if !exists {
				broken = append(broken, rawTarget)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan markdown links in %s: %w", relPath, err)
	}
	return broken, nil
}

// extractMarkdownLinkTargets parses CommonMark inline link destinations on a single line,
// supporting angle-bracket destinations (`[label](<target.md>)`), optional link titles
// (`[label](target.md "title")`), and backslash-escaped parentheses.
// Why: A naive regex `\[[^\]]+\]\(([^)\s]+)\)` skips valid CommonMark links containing
// `<...>` or optional titles, allowing broken bilingual switcher links to bypass the gate.
func extractMarkdownLinkTargets(line string) []string {
	var targets []string
	n := len(line)
	for i := 0; i < n; i++ {
		if line[i] == '`' {
			ticks := 1
			for i+ticks < n && line[i+ticks] == '`' {
				ticks++
			}
			i += ticks
			for i < n {
				if line[i] == '`' {
					closeTicks := 1
					for i+closeTicks < n && line[i+closeTicks] == '`' {
						closeTicks++
					}
					if closeTicks == ticks {
						i += closeTicks - 1
						break
					}
					i += closeTicks
					continue
				}
				i++
			}
			continue
		}
		if line[i] != '[' || (i > 0 && line[i-1] == '\\') {
			continue
		}
		closeBracket := -1
		for j := i + 1; j < n; j++ {
			if line[j] == '\\' && j+1 < n {
				j++
				continue
			}
			if line[j] == ']' {
				closeBracket = j
				break
			}
		}
		if closeBracket < 0 || closeBracket+1 >= n || line[closeBracket+1] != '(' {
			continue
		}
		dest, endParen, ok := parseCommonMarkLinkDestination(line, closeBracket+2)
		if !ok {
			continue
		}
		if dest != "" {
			targets = append(targets, dest)
		}
		i = endParen
	}
	return targets
}

func parseCommonMarkLinkDestination(line string, start int) (string, int, bool) {
	n := len(line)
	k := start
	for k < n && (line[k] == ' ' || line[k] == '\t') {
		k++
	}
	if k >= n {
		return "", 0, false
	}
	var buf strings.Builder
	if line[k] == '<' {
		k++
		closedAngle := false
		for k < n {
			if line[k] == '\\' && k+1 < n {
				buf.WriteByte(line[k+1])
				k += 2
				continue
			}
			if line[k] == '>' {
				closedAngle = true
				k++
				break
			}
			buf.WriteByte(line[k])
			k++
		}
		if !closedAngle {
			return "", 0, false
		}
	} else {
		parenDepth := 0
		for k < n {
			ch := line[k]
			if ch == '\\' && k+1 < n {
				buf.WriteByte(line[k+1])
				k += 2
				continue
			}
			if ch == ' ' || ch == '\t' {
				break
			}
			if ch == '(' {
				parenDepth++
			} else if ch == ')' {
				if parenDepth == 0 {
					break
				}
				parenDepth--
			}
			buf.WriteByte(ch)
			k++
		}
	}
	for k < n && (line[k] == ' ' || line[k] == '\t') {
		k++
	}
	if k < n && (line[k] == '"' || line[k] == '\'' || line[k] == '(') {
		openQuote := line[k]
		closeQuote := openQuote
		if openQuote == '(' {
			closeQuote = ')'
		}
		k++
		for k < n {
			if line[k] == '\\' && k+1 < n {
				k += 2
				continue
			}
			if line[k] == closeQuote {
				k++
				break
			}
			k++
		}
		for k < n && (line[k] == ' ' || line[k] == '\t') {
			k++
		}
	}
	if k >= n || line[k] != ')' {
		return "", 0, false
	}
	return buf.String(), k, true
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
				exists, existsErr := src.Exists(sib)
				if existsErr != nil {
					return fmt.Errorf("git commit policy gate: inspect sibling %q: %w", sib, existsErr)
				}
				if exists {
					missing = append(missing, fmt.Sprintf("%s (missing paired sibling %s)", f, sib))
				}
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
