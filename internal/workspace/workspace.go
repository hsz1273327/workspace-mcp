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
	"sort"
	"strconv"
	"strings"
	"time"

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
)

// Info describes a discovered repository under the canonical <host>/<owner>/<repo> layout.
type Info struct {
	Name            string `json:"name"`
	Host            string `json:"host"`
	Owner           string `json:"owner"`
	Repo            string `json:"repo"`
	Path            string `json:"path"`
	HasDevContainer bool   `json:"has_devcontainer"`
	IsGitRepo       bool   `json:"is_git_repo"`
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

// Service provides workspace discovery, safe file reading, search, and read-only Git status.
type Service struct {
	guard *security.PathGuard
}

// NewService creates a workspace Service bounded by guard.
func NewService(guard *security.PathGuard) *Service {
	return &Service{guard: guard}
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

	sort.Slice(result, func(i, j int) bool {
		return result[i].Name < result[j].Name
	})
	return result, nil
}

// ReadFile reads a bounded line range from a file within the workspace root.
func (s *Service) ReadFile(target string, startLine, maxLines int) (*ReadFileResult, error) {
	resolved, err := s.guard.Resolve(target)
	if err != nil {
		return nil, err
	}
	stat, err := os.Stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("stat file %q: %w", target, err)
	}
	if stat.IsDir() {
		return nil, fmt.Errorf("path %q is a directory", target)
	}
	if stat.Size() > maxReadSourceFileBytes {
		return nil, fmt.Errorf("file %q exceeds maximum readable size of %d bytes", target, maxReadSourceFileBytes)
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

	f, err := os.Open(resolved)
	if err != nil {
		return nil, fmt.Errorf("open file %q: %w", target, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	var out strings.Builder
	totalLines := 0
	endLine := startLine - 1
	truncated := false
	writtenBytes := 0

	for scanner.Scan() {
		totalLines++
		if totalLines < startLine {
			continue
		}
		if totalLines >= startLine+maxLines {
			truncated = true
			continue
		}
		line := scanner.Text()
		sepBytes := 0
		if out.Len() > 0 {
			sepBytes = 1
		}
		if writtenBytes+sepBytes+len(line) > maxReadFileBytes {
			truncated = true
			continue
		}
		if sepBytes > 0 {
			out.WriteByte('\n')
			writtenBytes++
		}
		out.WriteString(line)
		writtenBytes += len(line)
		endLine = totalLines
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan file %q: %w", target, err)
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

	if maxResults <= 0 {
		maxResults = defaultMaxSearch
	}
	if maxResults > maxSearchLimit {
		maxResults = maxSearchLimit
	}

	if matches, ok := s.searchCodeWithRG(searchRoot, pattern, maxResults); ok {
		return matches, nil
	}
	return s.searchCodeBuiltin(searchRoot, re, maxResults)
}

func (s *Service) searchCodeWithRG(searchRoot, pattern string, maxResults int) ([]SearchMatch, bool) {
	rgPath, err := exec.LookPath("rg")
	if err != nil {
		return nil, false
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, rgPath,
		"--no-heading",
		"--with-filename",
		"--line-number",
		"--color=never",
		"--max-filesize", "1M",
		"--max-count", strconv.Itoa(maxResults),
		"--", pattern, searchRoot,
	)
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
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		firstColon := strings.IndexByte(line, ':')
		if firstColon <= 0 {
			continue
		}
		rest := line[firstColon+1:]
		secondColon := strings.IndexByte(rest, ':')
		if secondColon <= 0 {
			continue
		}
		lineNo, parseErr := strconv.Atoi(rest[:secondColon])
		if parseErr != nil {
			continue
		}
		rel, relErr := filepath.Rel(s.guard.Root(), line[:firstColon])
		if relErr != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		matches = append(matches, SearchMatch{
			File: filepath.ToSlash(rel),
			Line: lineNo,
			Text: strings.TrimSpace(rest[secondColon+1:]),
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

func (s *Service) searchCodeBuiltin(searchRoot string, re *regexp.Regexp, maxResults int) ([]SearchMatch, error) {
	var matches []SearchMatch
	stopErr := errors.New("search limit reached")

	walkErr := filepath.WalkDir(searchRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == ".venv" {
				return filepath.SkipDir
			}
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil || info.Size() > maxSearchFileSz || !info.Mode().IsRegular() {
			return nil
		}

		fileMatches, scanErr := searchSingleFile(s.guard.Root(), path, re, maxResults-len(matches))
		if scanErr != nil {
			return nil
		}
		matches = append(matches, fileMatches...)
		if len(matches) >= maxResults {
			return stopErr
		}
		return nil
	})

	if walkErr != nil && !errors.Is(walkErr, stopErr) {
		return nil, fmt.Errorf("walk directory: %w", walkErr)
	}
	return matches, nil
}

func searchSingleFile(root, path string, re *regexp.Regexp, remaining int) ([]SearchMatch, error) {
	f, err := os.Open(path)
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
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	var hits []SearchMatch
	lineNo := 0
	for scanner.Scan() {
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

	gitArgs := []string{"-c", "safe.directory=" + workDir}
	if proj := s.guard.ProjectID(workDir); proj != "" {
		repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(proj))
		if repoRoot != workDir {
			gitArgs = append(gitArgs, "-c", "safe.directory="+repoRoot)
		}
	}
	gitArgs = append(gitArgs, "-C", workDir, "status", "--porcelain=v2", "--branch")

	cmd := exec.CommandContext(cmdCtx, "git", gitArgs...)
	out, err := cmd.CombinedOutput()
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
