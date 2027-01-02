package workspace

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// SearchCode searches text files under dir matching the regular expression pattern.
// It always uses the fd-pinned built-in Go walker so symlink swaps and reserved
// repository directories cannot escape workspace confinement.
func (s *Service) SearchCode(dir, pattern string, maxResults int) ([]SearchMatch, error) {
	return s.SearchCodeContext(context.Background(), dir, pattern, maxResults)
}

func (s *Service) hasSkippedRepoSegment(absPath string) bool {
	if s.guard.IsReservedPath(absPath) {
		return true
	}
	project := s.guard.ProjectID(absPath)
	if project == "" {
		return false
	}
	repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(project))
	relFromRepo, err := filepath.Rel(repoRoot, absPath)
	if err != nil || relFromRepo == "." || relFromRepo == "" {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(relFromRepo), "/") {
		if isSkippedRepoDirName(seg) {
			return true
		}
	}
	return false
}

// SearchCodeContext is like SearchCode but cancels the pinned built-in walker
// promptly when ctx is cancelled.
func (s *Service) SearchCodeContext(ctx context.Context, dir, pattern string, maxResults int) ([]SearchMatch, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(pattern) == "" {
		return nil, errcode.New(errcode.InvalidParams, "search pattern cannot be empty")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		//Why: Attach errcode.InvalidParams structurally so audit classification
		// never falls back to scanning regexp/syntax error text (which embeds raw
		// caller patterns in backticks and could otherwise spoof authz_denied or
		// policy_blocked).
		return nil, errcode.Wrap(errcode.InvalidParams, fmt.Sprintf("invalid regex %q", pattern), err)
	}

	searchRoot, err := s.guard.ResolveDir(dir)
	if err != nil {
		return nil, err
	}
	if afterResolveDirHook != nil {
		afterResolveDirHook()
	}
	if s.hasSkippedRepoSegment(searchRoot) {
		return []SearchMatch{}, nil
	}

	if maxResults <= 0 {
		maxResults = defaultMaxSearch
	}
	if maxResults > maxSearchLimit {
		maxResults = maxSearchLimit
	}

	//Why: Always use the handle-pinned in-root walker instead of shelling out to `rg <path>`,
	// because external `rg` opens the path string without NO_SYMLINKS pinning and could leak
	// host files if a directory is swapped to a symlink after ResolveDir.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.searchCodeBuiltin(ctx, searchRoot, re, maxResults)
}

func (s *Service) searchCodeBuiltin(ctx context.Context, searchRoot string, re *regexp.Regexp, maxResults int) ([]SearchMatch, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rootFD, err := security.OpenSafeRoot(s.guard.Root())
	if err != nil {
		return nil, fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = rootFD.Close() }()

	targetRoot, err := s.openPinnedDir(searchRoot)
	if err != nil {
		return nil, fmt.Errorf("pin search directory: %w", err)
	}
	defer func() { _ = targetRoot.Close() }()

	var matches []SearchMatch
	stopErr := errors.New("search limit reached")

	walkErr := fs.WalkDir(targetRoot.FS(), ".", func(relPath string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			if relPath == "." {
				return err
			}
			return nil
		}
		if relPath == "." {
			return nil
		}
		fullPath := filepath.Join(searchRoot, filepath.FromSlash(relPath))
		if s.guard.IsReservedPath(fullPath) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		//Why: Keep vendor/node_modules/.venv skips directory-only so regular files with those
		// names stay searchable (matching ListDir), while skipping .git regardless of entry type.
		if d.IsDir() {
			if s.hasSkippedRepoSegment(fullPath) || isSkippedRepoDirName(d.Name()) {
				return fs.SkipDir
			}
			return nil
		}
		// Check parent directory segments so direct searchCodeBuiltin callers still block
		// files under vendor/node_modules/.venv while keeping a regular file named vendor searchable.
		if s.hasSkippedRepoSegment(filepath.Dir(fullPath)) || strings.EqualFold(security.NormalizePathSegment(d.Name()), ".git") {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		//Why: Use handle-pinned targetRoot.Lstat instead of d.Info() because Go < 1.25.8
		// os.Root.OpenRoot drops parent path prefixes (Go #73868 / CVE-2026-27139), causing
		// d.Info() to fail with ENOENT on subdirectory roots and skip every file.
		info, infoErr := targetRoot.Lstat(filepath.FromSlash(relPath))
		if infoErr != nil || info.Size() > maxSearchFileSz || !info.Mode().IsRegular() {
			return nil
		}

		fileMatches, scanErr := searchSingleFile(ctx, rootFD, s.guard.Root(), fullPath, re, maxResults-len(matches))
		if scanErr != nil {
			//Why: Never silently swallow unsupported-platform SafeRoot errors as empty search matches.
			if errors.Is(scanErr, context.Canceled) || errors.Is(scanErr, context.DeadlineExceeded) ||
				errors.Is(scanErr, errors.ErrUnsupported) {
				return scanErr
			}
			return nil
		}
		matches = append(matches, fileMatches...)
		if len(matches) >= maxResults {
			return stopErr
		}
		return nil
	})

	if walkErr != nil && !errors.Is(walkErr, stopErr) {
		if errors.Is(walkErr, context.Canceled) || errors.Is(walkErr, context.DeadlineExceeded) {
			return nil, walkErr
		}
		return nil, fmt.Errorf("walk directory: %w", walkErr)
	}
	return matches, nil
}

func searchSingleFile(ctx context.Context, rootFD *security.SafeRoot, root, path string, re *regexp.Regexp, remaining int) ([]SearchMatch, error) {
	relPath, err := filepath.Rel(root, path)
	if err != nil || relPath == "." || relPath == ".." || strings.HasPrefix(relPath, ".."+string(filepath.Separator)) || filepath.IsAbs(relPath) {
		return nil, fmt.Errorf("path %q escapes workspace root", path)
	}
	f, err := security.OpenReadOnlyInRoot(rootFD, filepath.ToSlash(relPath), security.SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	head := make([]byte, 512)
	n, readErr := f.Read(head)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, readErr
	}
	if bytes.IndexByte(head[:n], 0) >= 0 {
		return nil, nil // skip binary file
	}
	if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
		return nil, seekErr
	}

	rel, err := filepath.Rel(root, path)
	if err != nil {
		rel = path
	}
	rel = filepath.ToSlash(rel)

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)

	var hits []SearchMatch
	lineNo := 0
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lineNo++
		line := scanner.Text()
		if re.MatchString(line) {
			hits = append(hits, SearchMatch{
				File: rel,
				Line: lineNo,
				Text: strings.TrimSpace(line),
			})
			if len(hits) >= remaining {
				break
			}
		}
	}
	return hits, scanner.Err()
}

// GitStatus returns read-only Git branch and working-tree status for dir.
// It scopes Git's safe.directory option to the validated repository path so
// containerized non-root deployments can inspect host-mounted repositories cleanly.
func (s *Service) GitStatus(ctx context.Context, dir string) (*GitStatusResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	workDir, err := s.guard.ResolveDir(dir)
	if err != nil {
		return nil, err
	}
	if afterResolveDirHook != nil {
		afterResolveDirHook()
	}
	pinnedDir, err := s.openPinnedDir(workDir)
	if err != nil {
		return nil, fmt.Errorf("pin git status directory %q: %w", dir, err)
	}
	defer func() { _ = pinnedDir.Close() }()
	if _, err := exec.LookPath("git"); err != nil {
		return nil, fmt.Errorf("required tool %q not found in PATH; install git on the host or use the workspace-mcp Docker image: %w", "git", err)
	}

	cmdCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	if err := security.ValidateRepoGitConfig(workDir); err != nil {
		return nil, err
	}
	gitArgs := append(security.SafeGitArgs(true), "-c", "safe.directory="+workDir)
	if proj := s.guard.ProjectID(workDir); proj != "" {
		repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(proj))
		if repoRoot != workDir {
			gitArgs = append(gitArgs, "-c", "safe.directory="+repoRoot)
		}
	}
	gitArgs = append(gitArgs, "-C", workDir, "status", "--porcelain=v2", "--branch")

	const maxGitStatusBytes = 4 * 1024 * 1024
	const maxGitStderrBytes = 64 * 1024
	var stdoutBuf boundedBuffer
	stdoutBuf.limit = maxGitStatusBytes
	var stderrBuf boundedBuffer
	stderrBuf.limit = maxGitStderrBytes

	cmd := exec.Command("git", gitArgs...)
	//Why: Use a minimal allowlisted environment plus SafeGitEnvPairs so read-only git status
	// never exposes ambient control-plane secret environment variables to git subprocesses.
	cmd.Env = safeGitStatusEnv()
	//Why: Keep stdout and stderr separate so git warnings on stderr never corrupt porcelain v2
	// entry parsing or flip Clean to false.
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	if beforeGitStatusExecHook != nil {
		beforeGitStatusExecHook()
	}
	//Why: Re-verify the pinned directory immediately before invoking git -C so a swap before
	// exec is rejected without executing git against an external repository.
	if err := s.verifyPinnedDirUnchanged(workDir, pinnedDir); err != nil {
		return nil, err
	}
	err = procutil.RunWithContext(cmdCtx, cmd)
	//Why: Verify the pinned directory BEFORE returning any git error/stderr or parsing stdout
	// so persistent swaps during execution cannot leak stderr or status output from an external
	// repo. (Defense-in-depth: a transient A -> outside -> A swap strictly inside git -C execution
	// remains a known path-string limitation on platforms where git cannot take a dirfd directly.)
	if verifyErr := s.verifyPinnedDirUnchanged(workDir, pinnedDir); verifyErr != nil {
		return nil, verifyErr
	}
	out := stdoutBuf.Bytes()
	if err != nil {
		detail := strings.TrimSpace(string(stderrBuf.Bytes()))
		if stderrBuf.truncated {
			detail += " (stderr truncated)"
		}
		if detail == "" {
			detail = strings.TrimSpace(string(out))
		}
		return nil, fmt.Errorf("git status failed: %w (%s)", err, detail)
	}
	//Why: Fail loudly on truncated stdout rather than returning a silently cut-off porcelain
	// status that could miss dirty files.
	if stdoutBuf.truncated {
		return nil, fmt.Errorf("git status output exceeded %d byte limit", maxGitStatusBytes)
	}

	res := &GitStatusResult{
		WorkDir: workDir,
		Entries: []string{},
	}
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if line == "" {
			continue
		}
		if branch, ok := strings.CutPrefix(line, "# branch.head "); ok {
			res.Branch = branch
			continue
		}
		if strings.HasPrefix(line, "# ") {
			continue
		}
		res.Entries = append(res.Entries, line)
	}
	res.Clean = len(res.Entries) == 0
	return res, nil
}

type boundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remaining := b.limit - b.buf.Len()
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *boundedBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

func safeGitStatusEnv() []string {
	allowed := map[string]struct{}{
		"PATH": {}, "HOME": {}, "USER": {}, "TMPDIR": {}, "TEMP": {}, "TMP": {},
		"LANG": {}, "LC_ALL": {}, "LC_CTYPE": {}, "TZ": {},
		"USERPROFILE": {}, "SYSTEMROOT": {}, "COMSPEC": {}, "HOMEDRIVE": {}, "HOMEPATH": {},
	}
	env := make([]string, 0, len(allowed)+8)
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		lookup := k
		if runtime.GOOS == "windows" {
			lookup = strings.ToUpper(k)
		}
		if _, keep := allowed[lookup]; keep {
			env = append(env, kv)
		}
	}
	gitPairs := make([][2]string, 0, len(security.SafeGitEnvPairs())+1)
	gitPairs = append(gitPairs, [2]string{"GIT_TERMINAL_PROMPT", "0"})
	gitPairs = append(gitPairs, security.SafeGitEnvPairs()...)
	return security.SetEnvPairs(env, gitPairs)
}
