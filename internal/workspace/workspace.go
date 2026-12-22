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
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

const (
	defaultReadLines       = 200
	maxReadLines           = 1000
	maxReadFileBytes       = 512 * 1024
	maxReadSourceFileBytes = 10 * 1024 * 1024
	maxSearchFileSz        = 1024 * 1024
	defaultMaxSearch       = 50
	maxSearchLimit         = 200
	defaultListDirDepth    = 1
	maxListDirDepth        = 5
	defaultListDirEntries  = 200
	maxListDirEntries      = 1000
)

// Info describes a discovered repository under the canonical <host>/<owner>/<repo> layout.
type Info struct {
	Alias           string `json:"alias"`
	Name            string `json:"name"`
	Host            string `json:"host"`
	Owner           string `json:"owner"`
	Repo            string `json:"repo"`
	Path            string `json:"path"`
	HasDevContainer bool   `json:"has_devcontainer"`
	IsGitRepo       bool   `json:"is_git_repo"`
}

// DirEntry describes a single file, directory, or symlink returned by ListDir.
type DirEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
	Size int64  `json:"size,omitempty"`
}

// ListDirResult holds the bounded directory listing returned by ListDir.
type ListDirResult struct {
	Dir           string     `json:"dir"`
	Project       string     `json:"project,omitempty"`
	Alias         string     `json:"alias,omitempty"`
	Entries       []DirEntry `json:"entries"`
	TotalReturned int        `json:"total_returned"`
	Truncated     bool       `json:"truncated"`
}

// ReadFileResult holds a bounded slice of lines read from a workspace file.
type ReadFileResult struct {
	Path       string `json:"path"`
	Content    string `json:"content"`
	StartLine  int    `json:"start_line"`
	EndLine    int    `json:"end_line"`
	TotalLines int    `json:"total_lines"`
	Truncated  bool   `json:"truncated"`
}

// SearchMatch represents a single code search hit.
type SearchMatch struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

// GitStatusResult summarizes read-only Git repository status.
type GitStatusResult struct {
	WorkDir string   `json:"work_dir"`
	Branch  string   `json:"branch"`
	Clean   bool     `json:"clean"`
	Entries []string `json:"entries"`
}

// Service provides workspace discovery, safe file reading, directory listing, search, and read-only Git status.
type Service struct {
	guard *security.PathGuard
}

// NewService creates a workspace Service bounded by guard.
func NewService(guard *security.PathGuard) *Service {
	return &Service{guard: guard}
}

// ResolveProject converts a workspace alias (e.g. "ws_repo_a1b2c3") or canonical project ID
// into its normalized canonical "<host>/<owner>/<repo>" identifier.
func (s *Service) ResolveProject(project string) (string, error) {
	return s.guard.ResolveProject(project)
}

// ResolvePathProject resolves target inside the workspace boundary (expanding aliases and symlinks)
// and returns its canonical "<host>/<owner>/<repo>" project ID, or "" if above repository depth.
func (s *Service) ResolvePathProject(target string) (string, error) {
	resolved, err := s.guard.Resolve(target)
	if err != nil {
		return "", err
	}
	return s.guard.ProjectID(resolved), nil
}

// IsProjectAllowed reports whether a canonical "<host>/<owner>/<repo>" project ID
// is permitted by workspace.allowed_projects.
func (s *Service) IsProjectAllowed(projectID string) bool {
	return s.guard.IsProjectAllowed(projectID)
}

// ResolveRepoRoot resolves a workspace alias (ws_...), canonical project ID, or path inside
// a repository to its canonical "<host>/<owner>/<repo>" project ID and repository root path.
func (s *Service) ResolveRepoRoot(target string) (string, string, error) {
	resolved, err := s.guard.Resolve(target)
	if err != nil {
		return "", "", err
	}
	projectID := s.guard.ProjectID(resolved)
	if projectID == "" {
		return "", "", fmt.Errorf("path %q must point to a repository (<host>/<owner>/<repo>)", target)
	}
	repoRoot, err := s.guard.Resolve(projectID)
	if err != nil {
		return "", "", err
	}
	return projectID, repoRoot, nil
}

// ResolveWorkDir resolves a workspace alias, canonical project ID, or subdirectory path inside
// a repository to (projectID, repoRoot, resolvedDir).
func (s *Service) ResolveWorkDir(target string) (string, string, string, error) {
	resolved, err := s.guard.Resolve(target)
	if err != nil {
		return "", "", "", err
	}
	projectID := s.guard.ProjectID(resolved)
	if projectID == "" {
		return "", "", "", fmt.Errorf("path %q must point inside a repository (<host>/<owner>/<repo>)", target)
	}
	repoRoot, err := s.guard.Resolve(projectID)
	if err != nil {
		return "", "", "", err
	}
	return projectID, repoRoot, resolved, nil
}

// ListWorkspaces discovers allowed repositories organized as <root>/<host>/<owner>/<repo>.
func (s *Service) ListWorkspaces() ([]Info, error) {
	hosts, err := os.ReadDir(s.guard.Root())
	if err != nil {
		return nil, fmt.Errorf("read workspace root: %w", err)
	}

	var result []Info
	for _, hostEntry := range hosts {
		host := hostEntry.Name()
		if !hostEntry.IsDir() || strings.HasPrefix(host, ".") {
			continue
		}
		hostPath := filepath.Join(s.guard.Root(), host)
		owners, ownerErr := os.ReadDir(hostPath)
		if ownerErr != nil {
			continue
		}
		for _, ownerEntry := range owners {
			owner := ownerEntry.Name()
			if !ownerEntry.IsDir() || strings.HasPrefix(owner, ".") {
				continue
			}
			ownerPath := filepath.Join(hostPath, owner)
			repos, repoErr := os.ReadDir(ownerPath)
			if repoErr != nil {
				continue
			}
			for _, repoEntry := range repos {
				repo := repoEntry.Name()
				if !repoEntry.IsDir() || strings.HasPrefix(repo, ".") {
					continue
				}
				name := host + "/" + owner + "/" + repo
				if !s.guard.IsProjectAllowed(name) {
					continue
				}
				fullPath := filepath.Join(ownerPath, repo)
				result = append(result, Info{
					Alias:           security.WorkspaceAlias(name),
					Name:            name,
					Host:            host,
					Owner:           owner,
					Repo:            repo,
					Path:            fullPath,
					HasDevContainer: fileExists(filepath.Join(fullPath, ".devcontainer", "devcontainer.json")),
					IsGitRepo:       pathExists(filepath.Join(fullPath, ".git")),
				})
			}
		}
	}

	// If two repositories collide on the same workspace alias, fall back to the
	// canonical <host>/<owner>/<repo> identifier so callers never route to the wrong repo.
	aliasCounts := make(map[string]int, len(result))
	for _, item := range result {
		aliasCounts[item.Alias]++
	}
	ambiguousAliases := s.guard.AmbiguousAliases()
	for i := range result {
		_, isAmbiguous := ambiguousAliases[result[i].Alias]
		if aliasCounts[result[i].Alias] > 1 || isAmbiguous {
			result[i].Alias = result[i].Name
		}
	}

	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result, nil
}

// ListDir lists files and subdirectories under dir up to maxDepth (1..5) and maxEntries (1..1000).
// It accepts either a dot-free workspace alias (e.g. "ws_repo_a1b2c3" or "ws_repo_a1b2c3/internal")
// or a canonical "<host>/<owner>/<repo>/..." path.
func (s *Service) ListDir(dir string, maxDepth int, includeHidden bool, maxEntries int) (*ListDirResult, error) {
	resolved, err := s.guard.ResolveDir(dir)
	if err != nil {
		return nil, err
	}
	if maxDepth <= 0 {
		maxDepth = defaultListDirDepth
	}
	if maxDepth > maxListDirDepth {
		maxDepth = maxListDirDepth
	}
	if maxEntries <= 0 {
		maxEntries = defaultListDirEntries
	}
	if maxEntries > maxListDirEntries {
		maxEntries = maxListDirEntries
	}

	entries := make([]DirEntry, 0)
	truncated := false
	stopErr := errors.New("list_dir entry limit reached")

	skipRoot := s.guard.IsReservedPath(resolved)
	if !skipRoot {
		if project := s.guard.ProjectID(resolved); project != "" {
			repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(project))
			if relFromRepo, relErr := filepath.Rel(repoRoot, resolved); relErr == nil && relFromRepo != "." && relFromRepo != "" {
				for _, seg := range strings.Split(filepath.ToSlash(relFromRepo), "/") {
					if isSkippedRepoDirName(seg) {
						skipRoot = true
						break
					}
					if !includeHidden && strings.HasPrefix(seg, ".") {
						skipRoot = true
						break
					}
				}
			}
		}
	}
	if skipRoot {
		relDir, relErr := filepath.Rel(s.guard.Root(), resolved)
		if relErr != nil {
			relDir = resolved
		}
		project := s.guard.ProjectID(resolved)
		alias := ""
		if project != "" {
			alias = security.WorkspaceAlias(project)
		}
		return &ListDirResult{
			Dir:           filepath.ToSlash(relDir),
			Project:       project,
			Alias:         alias,
			Entries:       entries,
			TotalReturned: 0,
			Truncated:     false,
		}, nil
	}

	walkErr := filepath.WalkDir(resolved, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == resolved {
				return err
			}
			return nil
		}
		if path == resolved {
			return nil
		}
		rel, relErr := filepath.Rel(resolved, path)
		if relErr != nil {
			return nil
		}
		slashedRel := filepath.ToSlash(rel)
		depth := strings.Count(slashedRel, "/") + 1
		name := d.Name()

		if s.guard.IsReservedPath(path) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if !includeHidden && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() && isSkippedRepoDirName(name) {
			return filepath.SkipDir
		}

		if len(entries) >= maxEntries {
			truncated = true
			return stopErr
		}

		entryType := "file"
		var size int64
		if d.Type()&os.ModeSymlink != 0 {
			entryType = "symlink"
		} else if d.IsDir() {
			entryType = "dir"
		} else if info, infoErr := d.Info(); infoErr == nil {
			size = info.Size()
		}

		entries = append(entries, DirEntry{
			Name: name,
			Path: slashedRel,
			Type: entryType,
			Size: size,
		})

		if d.IsDir() && depth >= maxDepth {
			return filepath.SkipDir
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, stopErr) {
		return nil, fmt.Errorf("list directory %q: %w", dir, walkErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	relDir, relErr := filepath.Rel(s.guard.Root(), resolved)
	if relErr != nil {
		relDir = resolved
	}
	project := s.guard.ProjectID(resolved)
	alias := ""
	if project != "" {
		alias = security.WorkspaceAlias(project)
	}

	return &ListDirResult{
		Dir:           filepath.ToSlash(relDir),
		Project:       project,
		Alias:         alias,
		Entries:       entries,
		TotalReturned: len(entries),
		Truncated:     truncated,
	}, nil
}

// isSkippedRepoDirName reports whether a directory segment should be skipped during
// workspace enumeration using case-insensitive and Windows trailing-dot/space normalized
// matching so `.GIT`, `.git.`, or `.git ` cannot bypass `.git` hiding.
func isSkippedRepoDirName(name string) bool {
	norm := security.NormalizePathSegment(name)
	return strings.EqualFold(norm, ".git") ||
		strings.EqualFold(norm, "node_modules") ||
		strings.EqualFold(norm, "vendor") ||
		strings.EqualFold(norm, ".venv")
}

// ReadFile reads a bounded line range from a file within the workspace root.
func (s *Service) ReadFile(target string, startLine, maxLines int) (*ReadFileResult, error) {
	return s.ReadFileContext(context.Background(), target, startLine, maxLines)
}

// ReadFileContext reads a bounded line range from a file within the workspace root,
// checking ctx cancellation periodically while scanning up to maxReadSourceFileBytes.
func (s *Service) ReadFileContext(ctx context.Context, target string, startLine, maxLines int) (*ReadFileResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if startLine <= 0 {
		startLine = 1
	}
	if maxLines <= 0 {
		maxLines = defaultReadLines
	}
	if maxLines > maxReadLines {
		maxLines = maxReadLines
	}

	f, resolved, err := s.guard.Open(target)
	if err != nil {
		return nil, fmt.Errorf("open file %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	fdStat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened file %q: %w", target, err)
	}
	if fdStat.IsDir() {
		return nil, fmt.Errorf("path %q is a directory", target)
	}
	if !fdStat.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", target)
	}
	if fdStat.Size() > maxReadSourceFileBytes {
		return nil, fmt.Errorf("file %q exceeds maximum readable size of %d bytes", target, maxReadSourceFileBytes)
	}

	limited := &io.LimitedReader{R: f, N: maxReadSourceFileBytes + 1}
	reader := bufio.NewReaderSize(limited, 64*1024)

	var out strings.Builder
	totalLines := 0
	endLine := startLine - 1
	truncated := false
	emitted := false
	capReached := false
	writtenBytes := 0

	for {
		if totalLines&0xff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		rawLine, readErr := reader.ReadBytes('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return nil, fmt.Errorf("scan file %q: %w", target, readErr)
		}
		if len(rawLine) == 0 && errors.Is(readErr, io.EOF) {
			break
		}
		totalLines++
		if totalLines < startLine {
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if totalLines >= startLine+maxLines {
			truncated = true
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if capReached {
			truncated = true
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		line := strings.TrimSuffix(string(rawLine), "\n")
		line = strings.TrimSuffix(line, "\r")
		sepBytes := 0
		if emitted {
			sepBytes = 1
		}
		if writtenBytes+sepBytes+len(line) > maxReadFileBytes {
			truncated = true
			capReached = true
			if !emitted {
				// First line in range exceeds maxReadFileBytes: emit a bounded prefix
				// rather than returning empty content for single-line minified files.
				prefix := line
				if len(prefix) > maxReadFileBytes {
					cut := maxReadFileBytes
					for cut > 0 && !utf8.RuneStart(prefix[cut]) {
						cut--
					}
					prefix = prefix[:cut]
				}
				out.WriteString(prefix)
				writtenBytes += len(prefix)
				emitted = true
				endLine = totalLines
			}
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}
		if sepBytes > 0 {
			out.WriteByte('\n')
			writtenBytes++
		}
		out.WriteString(line)
		writtenBytes += len(line)
		emitted = true
		endLine = totalLines
		if errors.Is(readErr, io.EOF) {
			break
		}
	}
	if limited.N == 0 {
		return nil, fmt.Errorf("file %q exceeds maximum readable size of %d bytes", target, maxReadSourceFileBytes)
	}
	if !emitted {
		//Why: When startLine is beyond EOF (or the file is empty), return EndLine=0
		// so callers never observe EndLine > TotalLines.
		endLine = 0
	}

	rel, err := filepath.Rel(s.guard.Root(), resolved)
	if err != nil {
		rel = resolved
	}

	return &ReadFileResult{
		Path:       filepath.ToSlash(rel),
		Content:    out.String(),
		StartLine:  startLine,
		EndLine:    endLine,
		TotalLines: totalLines,
		Truncated:  truncated,
	}, nil
}

// SearchCode searches text files under dir matching the regular expression pattern.
// When ripgrep (rg) is installed on the host, it uses rg for faster search and transparently
// falls back to the built-in Go walker otherwise.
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

// SearchCodeContext is like SearchCode but cancels the underlying search (including ripgrep)
// promptly when ctx is cancelled.
func (s *Service) SearchCodeContext(ctx context.Context, dir, pattern string, maxResults int) ([]SearchMatch, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(pattern) == "" {
		return nil, errors.New("search pattern cannot be empty")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, fmt.Errorf("invalid regex %q: %w", pattern, err)
	}

	searchRoot, err := s.guard.ResolveDir(dir)
	if err != nil {
		return nil, err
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

	if matches, ok := s.searchCodeWithRG(ctx, searchRoot, pattern, maxResults); ok {
		return matches, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.searchCodeBuiltin(ctx, searchRoot, re, maxResults)
}

func (s *Service) searchCodeWithRG(parentCtx context.Context, searchRoot, pattern string, maxResults int) ([]SearchMatch, bool) {
	rgPath, err := exec.LookPath("rg")
	if err != nil {
		return nil, false
	}

	ctx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, rgPath,
		"--no-heading",
		"--with-filename",
		"--null",
		"--line-number",
		"--color=never",
		"--hidden",
		"--no-ignore",
		"--max-filesize", "1M",
		"--max-count", strconv.Itoa(maxResults),
		"--glob", "!**/.git/**",
		"--glob", "!**/node_modules/**",
		"--glob", "!**/vendor/**",
		"--glob", "!**/.venv/**",
		"--glob", "!**/"+security.ReviewWorktreeDirName+"/**",
		"--", pattern, searchRoot,
	)
	//Why: Keep child process environment free of ambient secrets and RIPGREP_CONFIG_PATH,
	// and apply process-group + WaitDelay hardening consistent with other control-plane subprocesses.
	cmd.Env = filterRGEnv(os.Environ())
	procutil.ConfigureProcessGroup(cmd)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, false
	}
	if err := cmd.Start(); err != nil {
		return nil, false
	}

	var matches []SearchMatch
	reachedLimit := false
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		nulIdx := strings.IndexByte(line, 0)
		if nulIdx <= 0 {
			continue
		}
		filePath := line[:nulIdx]
		rest := line[nulIdx+1:]
		colonIdx := strings.IndexByte(rest, ':')
		if colonIdx <= 0 {
			continue
		}
		lineNo, parseErr := strconv.Atoi(rest[:colonIdx])
		if parseErr != nil {
			continue
		}
		if s.hasSkippedRepoSegment(filePath) {
			continue
		}
		rel, relErr := filepath.Rel(s.guard.Root(), filePath)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		matches = append(matches, SearchMatch{
			File: filepath.ToSlash(rel),
			Line: lineNo,
			Text: strings.TrimSpace(rest[colonIdx+1:]),
		})
		if len(matches) >= maxResults {
			reachedLimit = true
			cancel()
			break
		}
	}
	scanErr := scanner.Err()
	waitErr := cmd.Wait()

	if reachedLimit {
		return matches, true
	}
	if scanErr != nil {
		return nil, false
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) && exitErr.ExitCode() == 1 {
			return []SearchMatch{}, true
		}
		return nil, false
	}
	return matches, true
}

func filterRGEnv(env []string) []string {
	out := make([]string, 0, 8)
	for _, kv := range env {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || k == "" {
			continue
		}
		upper := strings.ToUpper(k)
		switch upper {
		case "PATH", "LANG", "TERM", "TZ", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "WINDIR":
			out = append(out, kv)
		default:
			if strings.HasPrefix(upper, "LC_") {
				out = append(out, kv)
			}
		}
	}
	if len(out) == 0 {
		return []string{}
	}
	return out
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

	var matches []SearchMatch
	stopErr := errors.New("search limit reached")

	walkErr := filepath.WalkDir(searchRoot, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			if path == searchRoot {
				return err
			}
			return nil
		}
		if s.hasSkippedRepoSegment(path) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if isSkippedRepoDirName(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil || info.Size() > maxSearchFileSz || !info.Mode().IsRegular() {
			return nil
		}

		fileMatches, scanErr := searchSingleFile(ctx, rootFD, s.guard.Root(), path, re, maxResults-len(matches))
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
	workDir, err := s.guard.ResolveDir(dir)
	if err != nil {
		return nil, err
	}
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
	var outBuf boundedBuffer
	outBuf.limit = maxGitStatusBytes

	cmd := exec.CommandContext(cmdCtx, "git", gitArgs...)
	//Why: Use a minimal allowlisted environment plus SafeGitEnvPairs so read-only git status
	// never exposes ambient control-plane secret environment variables to git subprocesses.
	cmd.Env = safeGitStatusEnv()
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	err = procutil.RunWithContext(cmdCtx, cmd)
	out := outBuf.Bytes()
	if err != nil {
		return nil, fmt.Errorf("git status failed: %w (%s)", err, strings.TrimSpace(string(out)))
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

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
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
