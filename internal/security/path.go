package security

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

const (
	workspaceAliasPrefix = "ws_"
	// ReviewWorktreeDirName is the reserved hidden directory under workspace.root used by
	// review_code for isolated detached git worktrees. It must never be reachable through
	// PathGuard so MCP clients cannot read/list committed review snapshots.
	ReviewWorktreeDirName = ".workspace-mcp-review"
	reviewWorktreeDirName = ReviewWorktreeDirName
)

// PathGuard confines all filesystem and working-directory operations inside a workspace root
// organized under the canonical <host>/<owner>/<repo> directory layout.
type PathGuard struct {
	root            string
	allowedProjects []string
}

// NewPathGuard constructs a PathGuard rooted at root, optionally restricted to allowedProjects.
// Entries in allowedProjects may be full canonical repository IDs ("github.com/org/repo")
// or host/group prefixes ("github.com/org", "gitea.example.com").
func NewPathGuard(root string, allowedProjects []string) (*PathGuard, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("workspace root cannot be empty")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve absolute root: %w", err)
	}
	resolvedRoot, err := resolveWithMissingSuffix(absRoot)
	if err != nil {
		return nil, fmt.Errorf("canonicalize root: %w", err)
	}

	var allowed []string
	seen := make(map[string]struct{}, len(allowedProjects))
	for _, p := range allowedProjects {
		norm, err := NormalizeAllowedProjectEntry(p)
		if err != nil {
			return nil, fmt.Errorf("invalid allowed_projects entry %q: %w", p, err)
		}
		if norm == "" {
			continue
		}
		if _, dup := seen[norm]; !dup {
			seen[norm] = struct{}{}
			allowed = append(allowed, norm)
		}
	}

	return &PathGuard{
		root:            resolvedRoot,
		allowedProjects: allowed,
	}, nil
}

// WorkspaceAlias computes a deterministic, dot-free, URL-safe short identifier
// (e.g. "ws_openkatsura_a1b2c3") for a canonical "<host>/<owner>/<repo>" workspace ID.
// Using this alias in MCP tool arguments avoids host-side URL/domain reachability filters.
func WorkspaceAlias(canonicalID string) string {
	norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(canonicalID)), "/")
	if norm == "" {
		return ""
	}
	parts := strings.Split(norm, "/")
	repoPart := parts[len(parts)-1]

	var slug strings.Builder
	slug.Grow(len(repoPart))
	for i := 0; i < len(repoPart) && slug.Len() < 24; i++ {
		c := repoPart[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_':
			slug.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			slug.WriteByte(c + ('a' - 'A'))
		default:
			slug.WriteByte('_')
		}
	}
	cleanSlug := strings.Trim(slug.String(), "_-")
	if cleanSlug == "" {
		cleanSlug = "repo"
	}

	sum := sha256.Sum256([]byte(norm))
	return workspaceAliasPrefix + cleanSlug + "_" + hex.EncodeToString(sum[:3])
}

// NormalizeAllowedProjectEntry validates and normalizes an allowed_projects entry
// ("<host>", "<host>/<owner>", or "<host>/<owner>/<repo>").
func NormalizeAllowedProjectEntry(entry string) (string, error) {
	trimmed := strings.TrimSpace(entry)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("contains null byte")
	}
	slashed := strings.Trim(filepath.ToSlash(trimmed), "/")
	if slashed == "" || slashed == "." {
		return "", errors.New("cannot allow bare workspace root")
	}
	segs := strings.Split(slashed, "/")
	if len(segs) > 3 {
		return "", errors.New("cannot exceed 3 segments (<host>/<owner>/<repo>)")
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("contains invalid path segment")
		}
	}
	return slashed, nil
}

// Root returns the canonicalized workspace root path.
func (g *PathGuard) Root() string {
	return g.root
}

// IsReservedPath reports whether resolved lies inside an internal reserved workspace
// directory (such as .workspace-mcp-review) that must never be exposed to MCP clients.
func (g *PathGuard) IsReservedPath(resolved string) bool {
	if g == nil {
		return false
	}
	return isReviewWorktreePath(g.root, resolved)
}

// ProjectID extracts the canonical "<host>/<owner>/<repo>" identifier from a resolved path
// inside the workspace root, or returns "" if the path is shallower than 3 segments.
func (g *PathGuard) ProjectID(resolvedPath string) string {
	if !isWithinRoot(g.root, resolvedPath) || resolvedPath == g.root {
		return ""
	}
	rel, err := filepath.Rel(g.root, resolvedPath)
	if err != nil {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	//Why: Case-insensitive filesystems (macOS/Windows) resolve .WORKSPACE-MCP-REVIEW to the same reserved dir.
	if len(parts) < 3 || strings.EqualFold(parts[0], reviewWorktreeDirName) {
		return ""
	}
	return parts[0] + "/" + parts[1] + "/" + parts[2]
}

// MatchAllowedProject reports whether a canonical "<host>/<owner>/<repo>" project ID
// matches any normalized entry in allowed (returning true when allowed is empty).
func MatchAllowedProject(projectID string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(projectID)), "/")
	if len(strings.Split(norm, "/")) < 3 {
		return false
	}
	for _, entry := range allowed {
		if norm == entry || strings.HasPrefix(norm, entry+"/") {
			return true
		}
	}
	return false
}

// IsProjectAllowed reports whether a canonical "<host>/<owner>/<repo>" project ID
// matches the configured allowlist (or returns true when no allowlist is configured).
func (g *PathGuard) IsProjectAllowed(projectID string) bool {
	return MatchAllowedProject(projectID, g.allowedProjects)
}

// ResolveProject converts either a workspace alias (e.g. "ws_repo_a1b2c3") or a canonical
// "<host>/<owner>/<repo>" identifier into the normalized canonical project ID.
func (g *PathGuard) ResolveProject(project string) (string, error) {
	trimmed := strings.TrimSpace(project)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, 0) {
		return "", errors.New("project contains null byte")
	}
	norm := strings.Trim(filepath.ToSlash(trimmed), "/")
	if strings.HasPrefix(norm, workspaceAliasPrefix) && !strings.Contains(norm, "/") {
		canonical, ambiguous, ok := g.lookupAlias(norm)
		if ambiguous {
			return "", fmt.Errorf("ambiguous workspace alias %q matches multiple repositories; use canonical <host>/<owner>/<repo> path", norm)
		}
		if !ok {
			return "", fmt.Errorf("unknown workspace alias %q", norm)
		}
		if !g.IsProjectAllowed(canonical) {
			return "", fmt.Errorf("project %q is not in allowed_projects", canonical)
		}
		return canonical, nil
	}
	return norm, nil
}

// Resolve validates and canonicalizes a relative or absolute path within the workspace boundary.
// Relative paths starting with a dot-free workspace alias (e.g. "ws_repo_a1b2c3" or "ws_repo_a1b2c3/sub/file.go")
// are transparently expanded to their canonical "<host>/<owner>/<repo>" path before validation.
func (g *PathGuard) Resolve(target string) (string, error) {
	if strings.ContainsRune(target, 0) {
		return "", errors.New("path contains null byte")
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" || trimmed == "." {
		if len(g.allowedProjects) > 0 {
			return "", errors.New("path must specify an allowed <host>/<owner>/<repo> project when allowed_projects is configured")
		}
		return g.root, nil
	}

	if !filepath.IsAbs(trimmed) {
		expanded, err := g.expandAliasPrefix(trimmed)
		if err != nil {
			return "", err
		}
		trimmed = expanded
	}

	var candidate string
	if filepath.IsAbs(trimmed) {
		candidate = filepath.Clean(trimmed)
	} else {
		candidate = filepath.Clean(filepath.Join(g.root, trimmed))
	}

	resolved, err := resolveWithMissingSuffix(candidate)
	if err != nil {
		return "", fmt.Errorf("resolve path %q: %w", target, err)
	}

	if !isWithinRoot(g.root, resolved) {
		return "", fmt.Errorf("path %q escapes workspace root", target)
	}
	if isReviewWorktreePath(g.root, resolved) {
		return "", fmt.Errorf("path %q is inside the reserved review worktree directory", target)
	}

	if len(g.allowedProjects) > 0 {
		if resolved == g.root {
			return "", errors.New("workspace root cannot be targeted directly when allowed_projects is configured")
		}
		projID := g.ProjectID(resolved)
		if projID == "" {
			return "", fmt.Errorf("path %q must target a <host>/<owner>/<repo> repository when allowed_projects is configured", target)
		}
		if !g.IsProjectAllowed(projID) {
			return "", fmt.Errorf("project %q is not in allowed_projects", projID)
		}
	}

	return resolved, nil
}

func (g *PathGuard) expandAliasPrefix(rel string) (string, error) {
	slashed := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	seg0 := slashed
	rest := ""
	if idx := strings.IndexByte(slashed, '/'); idx >= 0 {
		seg0 = slashed[:idx]
		rest = slashed[idx+1:]
	}
	if !strings.HasPrefix(seg0, workspaceAliasPrefix) {
		return rel, nil
	}
	canonical, ambiguous, ok := g.lookupAlias(seg0)
	if ambiguous {
		return "", fmt.Errorf("ambiguous workspace alias %q matches multiple repositories; use canonical <host>/<owner>/<repo> path", seg0)
	}
	if !ok {
		// Fall back to literal path only if a top-level directory with that exact name exists.
		if _, err := os.Stat(filepath.Join(g.root, seg0)); err == nil {
			return rel, nil
		}
		return "", fmt.Errorf("unknown workspace alias %q", seg0)
	}
	if rest == "" {
		return filepath.FromSlash(canonical), nil
	}
	return filepath.FromSlash(canonical + "/" + rest), nil
}

// IsAliasAmbiguous reports whether alias collides across multiple repositories under root.
func (g *PathGuard) IsAliasAmbiguous(alias string) bool {
	_, ambiguous, _ := g.lookupAlias(alias)
	return ambiguous
}

// AmbiguousAliases returns the set of workspace aliases that currently collide across
// multiple repositories under root in a single directory scan.
func (g *PathGuard) AmbiguousAliases() map[string]struct{} {
	_, ambiguous := g.scanAliases()
	return ambiguous
}

func (g *PathGuard) lookupAlias(alias string) (string, bool, bool) {
	fresh, ambiguous := g.scanAliases()
	if _, amb := ambiguous[alias]; amb {
		return "", true, false
	}
	canonical, found := fresh[alias]
	return canonical, false, found
}

func (g *PathGuard) scanAliases() (map[string]string, map[string]struct{}) {
	result := make(map[string]string)
	ambiguous := make(map[string]struct{})
	hosts, err := os.ReadDir(g.root)
	if err != nil {
		return result, ambiguous
	}
	for _, hostEntry := range hosts {
		host := hostEntry.Name()
		if !hostEntry.IsDir() || strings.HasPrefix(host, ".") {
			continue
		}
		hostPath := filepath.Join(g.root, host)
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
				canonical := host + "/" + owner + "/" + repo
				alias := WorkspaceAlias(canonical)
				if _, alreadyAmb := ambiguous[alias]; alreadyAmb {
					slog.Warn("workspace alias collision detected; rejecting ambiguous alias",
						"alias", alias,
						"canonical", canonical,
					)
					continue
				}
				if existing, ok := result[alias]; ok && existing != canonical {
					slog.Warn("workspace alias collision detected; rejecting ambiguous alias",
						"alias", alias,
						"canonical_a", existing,
						"canonical_b", canonical,
					)
					delete(result, alias)
					ambiguous[alias] = struct{}{}
					continue
				}
				result[alias] = canonical
			}
		}
	}
	return result, ambiguous
}

// Open validates target and opens it through an fd-pinned os.Root confined to the
// target's repository root (when inside a <host>/<owner>/<repo> project) or the
// workspace root otherwise. Using os.OpenRoot eliminates symlink-swap TOCTOU races
// between path validation and file open.
func (g *PathGuard) Open(target string) (*os.File, string, error) {
	resolved, err := g.Resolve(target)
	if err != nil {
		return nil, "", err
	}
	baseRoot := g.root
	if proj := g.ProjectID(resolved); proj != "" {
		baseRoot = filepath.Join(g.root, filepath.FromSlash(proj))
	}
	rel, err := filepath.Rel(baseRoot, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, "", fmt.Errorf("path %q is outside confined root", target)
	}
	if rel == "." {
		return nil, "", fmt.Errorf("path %q is a directory (not a regular file)", target)
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if strings.EqualFold(seg, ".git") {
			return nil, "", fmt.Errorf("path %q accesses protected .git metadata", target)
		}
	}
	root, err := os.OpenRoot(baseRoot)
	if err != nil {
		return nil, "", fmt.Errorf("open confined root for %q: %w", target, err)
	}
	defer func() { _ = root.Close() }()

	//Why: g.Resolve has already resolved all legitimate symlinks, so no component of rel
	// should be a symlink inside baseRoot. Lstat every path prefix via os.Root before opening
	// and verify os.SameFile on the opened fd so a concurrent writer cannot swap a component
	// to an in-repo symlink pointing at .git/ between Resolve and root.Open.
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i := range parts {
		prefix := filepath.FromSlash(strings.Join(parts[:i+1], "/"))
		linfo, lerr := root.Lstat(prefix)
		if lerr != nil {
			return nil, "", lerr
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, "", fmt.Errorf("path %q traverses unexpected symlink component %q", target, parts[i])
		}
	}
	info, err := root.Lstat(rel)
	if err != nil {
		return nil, "", err
	}
	if info.IsDir() {
		return nil, "", fmt.Errorf("path %q is a directory", target)
	}
	if !info.Mode().IsRegular() {
		return nil, "", fmt.Errorf("path %q is not a regular file", target)
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, "", err
	}
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, "", err
	}
	if !os.SameFile(info, finfo) || !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", fmt.Errorf("path %q changed concurrently during open", target)
	}
	return f, resolved, nil
}

// ResolveDir resolves a path and verifies that it exists and is a directory.
func (g *PathGuard) ResolveDir(target string) (string, error) {
	resolved, err := g.Resolve(target)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat directory %q: %w", target, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("path %q is not a directory", target)
	}
	return resolved, nil
}

func isReviewWorktreePath(root, path string) bool {
	if path == root {
		return false
	}
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	return len(parts) > 0 && strings.EqualFold(parts[0], reviewWorktreeDirName)
}

func isWithinRoot(root, path string) bool {
	if path == root {
		return true
	}
	prefix := root
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	return strings.HasPrefix(path, prefix)
}

const maxMissingSuffixSymlinkHops = 40

// resolveWithMissingSuffix evaluates symlinks on the deepest existing ancestor
// and appends any non-existent trailing path components cleanly. Dangling symlinks
// are followed via os.Readlink (bounded by maxMissingSuffixSymlinkHops) so targets
// escaping the workspace root are detected by subsequent containment checks.
func resolveWithMissingSuffix(path string) (string, error) {
	return resolveWithMissingSuffixDepth(path, 0)
}

func resolveWithMissingSuffixDepth(path string, depth int) (string, error) {
	cleaned := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return resolved, nil
	}

	var missing []string
	cur := cleaned
	for {
		if info, lstatErr := os.Lstat(cur); lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
			if depth >= maxMissingSuffixSymlinkHops {
				return "", errors.New("too many symlink levels")
			}
			target, err := os.Readlink(cur)
			if err != nil {
				return "", err
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			parts := make([]string, 0, len(missing)+1)
			parts = append(parts, target)
			for i := len(missing) - 1; i >= 0; i-- {
				parts = append(parts, missing[i])
			}
			return resolveWithMissingSuffixDepth(filepath.Join(parts...), depth+1)
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned, nil
		}
		missing = append(missing, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(missing)+1)
			parts = append(parts, resolved)
			for i := len(missing) - 1; i >= 0; i-- {
				parts = append(parts, missing[i])
			}
			return filepath.Join(parts...), nil
		}
	}
}
