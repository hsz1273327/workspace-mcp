package workspace

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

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
	//Why: Walk from an fd-pinned *os.Root and open each host/owner/repo via openPinnedChildDir
	// so concurrent symlink swaps cannot cause discovery to traverse outside the workspace root.
	wsRoot, err := security.OpenSafeOSRoot(s.guard.Root())
	if err != nil {
		return nil, fmt.Errorf("read workspace root: %w", err)
	}
	defer func() { _ = wsRoot.Close() }()

	hosts, err := fs.ReadDir(wsRoot.FS(), ".")
	if err != nil {
		return nil, fmt.Errorf("read workspace root: %w", err)
	}

	var result []Info
	for _, hostEntry := range hosts {
		host := hostEntry.Name()
		if !hostEntry.IsDir() || hostEntry.Type()&os.ModeSymlink != 0 || strings.HasPrefix(host, ".") {
			continue
		}
		hostRoot, hErr := openPinnedChildDir(wsRoot, host)
		if hErr != nil {
			continue
		}
		owners, ownerErr := fs.ReadDir(hostRoot.FS(), ".")
		if ownerErr != nil {
			_ = hostRoot.Close()
			continue
		}
		for _, ownerEntry := range owners {
			owner := ownerEntry.Name()
			if !ownerEntry.IsDir() || ownerEntry.Type()&os.ModeSymlink != 0 || strings.HasPrefix(owner, ".") {
				continue
			}
			ownerRoot, oErr := openPinnedChildDir(hostRoot, owner)
			if oErr != nil {
				continue
			}
			repos, repoErr := fs.ReadDir(ownerRoot.FS(), ".")
			if repoErr != nil {
				_ = ownerRoot.Close()
				continue
			}
			for _, repoEntry := range repos {
				repo := repoEntry.Name()
				if !repoEntry.IsDir() || repoEntry.Type()&os.ModeSymlink != 0 || strings.HasPrefix(repo, ".") {
					continue
				}
				name := host + "/" + owner + "/" + repo
				if !s.guard.IsProjectAllowed(name) {
					continue
				}
				repoRoot, rErr := openPinnedChildDir(ownerRoot, repo)
				if rErr != nil {
					continue
				}
				fullPath := filepath.Join(s.guard.Root(), host, owner, repo)
				hasDC := rootFileExists(repoRoot, filepath.Join(".devcontainer", "devcontainer.json"))
				_, gitErr := repoRoot.Lstat(".git")
				_ = repoRoot.Close()
				result = append(result, Info{
					Alias:           security.WorkspaceAlias(name),
					Name:            name,
					Host:            host,
					Owner:           owner,
					Repo:            repo,
					Path:            fullPath,
					HasDevContainer: hasDC,
					IsGitRepo:       gitErr == nil,
				})
			}
			_ = ownerRoot.Close()
		}
		_ = hostRoot.Close()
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
	if afterResolveDirHook != nil {
		afterResolveDirHook()
	}
	targetRoot, err := s.openPinnedDir(resolved)
	if err != nil {
		return nil, fmt.Errorf("pin directory %q: %w", dir, err)
	}
	defer func() { _ = targetRoot.Close() }()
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

	if s.shouldSkipListDirRoot(resolved, includeHidden) {
		return s.buildListDirResult(resolved, entries, false), nil
	}

	//Why: Walk the pinned *os.Root handle rather than the path string so a concurrent
	// symlink swap on any parent segment cannot redirect ListDir outside the workspace.
	walkErr := fs.WalkDir(targetRoot.FS(), ".", func(relPath string, d fs.DirEntry, err error) error {
		if err != nil {
			if relPath == "." {
				return err
			}
			return nil
		}
		if relPath == "." {
			return nil
		}
		slashedRel := relPath
		fullPath := filepath.Join(resolved, filepath.FromSlash(relPath))
		depth := strings.Count(slashedRel, "/") + 1
		name := d.Name()

		if s.guard.IsReservedPath(fullPath) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if !includeHidden && strings.HasPrefix(name, ".") {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		//Why: Skip .git regardless of entry type so linked-worktree/submodule .git pointer files
		// or symlinks are never exposed even when includeHidden=true, while leaving ordinary files
		// named vendor/node_modules/.venv visible.
		if d.IsDir() && isSkippedRepoDirName(name) {
			return fs.SkipDir
		}
		if strings.EqualFold(security.NormalizePathSegment(name), ".git") {
			return nil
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
		} else if info, infoErr := targetRoot.Lstat(filepath.FromSlash(relPath)); infoErr == nil {
			//Why: Use handle-pinned targetRoot.Lstat instead of d.Info() because Go < 1.25.8
			// os.Root.OpenRoot drops parent path prefixes (Go #73868 / CVE-2026-27139), causing
			// d.Info() to run path-based lstat on truncated relative paths (ENOENT).
			size = info.Size()
		}

		entries = append(entries, DirEntry{
			Name: name,
			Path: slashedRel,
			Type: entryType,
			Size: size,
		})

		if d.IsDir() && depth >= maxDepth {
			return fs.SkipDir
		}
		return nil
	})
	if walkErr != nil && !errors.Is(walkErr, stopErr) {
		return nil, fmt.Errorf("list directory %q: %w", dir, walkErr)
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Path < entries[j].Path
	})

	return s.buildListDirResult(resolved, entries, truncated), nil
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

func (s *Service) shouldSkipListDirRoot(resolved string, includeHidden bool) bool {
	if s.guard.IsReservedPath(resolved) {
		return true
	}
	//Why: Always reject .git metadata segments at any depth relative to the workspace root,
	// including when ProjectID(resolved) == "" (e.g. <workspace>/.git or <workspace>/<host>/.git).
	if relFromRoot, relErr := filepath.Rel(s.guard.Root(), resolved); relErr == nil && relFromRoot != "." && relFromRoot != "" {
		project := s.guard.ProjectID(resolved)
		for _, seg := range strings.Split(filepath.ToSlash(relFromRoot), "/") {
			if strings.EqualFold(security.NormalizePathSegment(seg), ".git") {
				return true
			}
			if project == "" && (isSkippedRepoDirName(seg) || (!includeHidden && strings.HasPrefix(seg, "."))) {
				return true
			}
		}
	}
	project := s.guard.ProjectID(resolved)
	if project == "" {
		return false
	}
	repoRoot := filepath.Join(s.guard.Root(), filepath.FromSlash(project))
	relFromRepo, relErr := filepath.Rel(repoRoot, resolved)
	if relErr != nil || relFromRepo == "." || relFromRepo == "" {
		return false
	}
	for _, seg := range strings.Split(filepath.ToSlash(relFromRepo), "/") {
		if isSkippedRepoDirName(seg) || (!includeHidden && strings.HasPrefix(seg, ".")) {
			return true
		}
	}
	return false
}

func (s *Service) buildListDirResult(resolved string, entries []DirEntry, truncated bool) *ListDirResult {
	relDir, relErr := filepath.Rel(s.guard.Root(), resolved)
	if relErr != nil {
		relDir = resolved
	}
	project := s.guard.ProjectID(resolved)
	alias := s.safeAlias(project)
	return &ListDirResult{
		Dir:           filepath.ToSlash(relDir),
		Project:       project,
		Alias:         alias,
		Entries:       entries,
		TotalReturned: len(entries),
		Truncated:     truncated,
	}
}

func (s *Service) safeAlias(project string) string {
	if project == "" {
		return ""
	}
	alias := security.WorkspaceAlias(project)
	if s.guard != nil {
		if _, ambiguous := s.guard.AmbiguousAliases()[alias]; ambiguous {
			return project
		}
	}
	return alias
}

func openPinnedChildDir(parent *os.Root, name string) (*os.Root, error) {
	info, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return nil, fmt.Errorf("not a regular directory: %q", name)
	}
	child, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	openedInfo, err := child.Stat(".")
	if err != nil || !os.SameFile(info, openedInfo) {
		_ = child.Close()
		return nil, fmt.Errorf("directory %q changed concurrently", name)
	}
	return child, nil
}

func rootFileExists(root *os.Root, rel string) bool {
	info, err := root.Lstat(rel)
	return err == nil && info.Mode().IsRegular()
}
