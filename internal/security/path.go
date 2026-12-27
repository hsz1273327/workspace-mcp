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
	"sync"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

const (
	workspaceAliasPrefix = "ws_"
	aliasCacheTTL        = 2 * time.Second
	// ReviewWorktreeDirName is the reserved hidden directory under workspace.root used by
	// review_code for isolated detached git worktrees. It must never be reachable through
	// PathGuard so MCP clients cannot read/list committed review snapshots.
	ReviewWorktreeDirName = ".workspace-mcp-review"
	reviewWorktreeDirName = ReviewWorktreeDirName
)

type dirFingerprint struct {
	mtimeNano int64
	size      int64
	nlink     uint64
}

type aliasCacheEntry struct {
	aliases   map[string]string
	ambiguous map[string]struct{}
	dirStats  map[string]dirFingerprint
	scannedAt time.Time
}

// PathGuard confines all filesystem and working-directory operations inside a workspace root
// organized under the canonical <host>/<owner>/<repo> directory layout.
type PathGuard struct {
	root            string
	allowedProjects config.StringAllowlist
	aliasMu         sync.RWMutex
	aliasCache      *aliasCacheEntry
}

// NewPathGuard constructs a PathGuard rooted at root, optionally restricted to allowedProjects.
// Entries in allowedProjects may be full canonical repository IDs ("github.com/org/repo")
// or host/group prefixes ("github.com/org", "gitea.example.com").
func NewPathGuard(root string, allowedProjects config.StringAllowlist) (*PathGuard, error) {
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

	normalized, err := normalizeAllowlistProjects(allowedProjects, "workspace.allowed_projects")
	if err != nil {
		return nil, err
	}

	return &PathGuard{
		root:            resolvedRoot,
		allowedProjects: normalized,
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
	//Why: Case-insensitive filesystems and Windows trailing dot/space normalization resolve
	// variants like ".WORKSPACE-MCP-REVIEW" or ".workspace-mcp-review." to the same reserved dir.
	if len(parts) < 3 || strings.EqualFold(NormalizePathSegment(parts[0]), reviewWorktreeDirName) {
		return ""
	}
	return parts[0] + "/" + parts[1] + "/" + parts[2]
}

// MatchAllowedProject reports whether a canonical "<host>/<owner>/<repo>" project ID
// matches the three-state allowlist: Unrestricted permits all valid 3-segment project IDs,
// DenyAll denies all, and Explicit permits entries matching exact or prefix segments.
func MatchAllowedProject(projectID string, allowed config.StringAllowlist) bool {
	norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(projectID)), "/")
	if len(strings.Split(norm, "/")) < 3 {
		return false
	}
	if allowed.IsUnrestricted() {
		return true
	}
	if !allowed.IsExplicit() {
		return false
	}
	for _, entry := range allowed.Items() {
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
		return "", pathInvalidError("project contains null byte")
	}
	norm := strings.Trim(filepath.ToSlash(trimmed), "/")
	if strings.HasPrefix(norm, workspaceAliasPrefix) && !strings.Contains(norm, "/") {
		canonical, ambiguous, ok := g.lookupAlias(norm)
		if ambiguous {
			return "", pathInvalidErrorf("ambiguous workspace alias %q matches multiple repositories; use canonical <host>/<owner>/<repo> path", norm)
		}
		if !ok {
			return "", pathInvalidErrorf("unknown workspace alias %q", norm)
		}
		if !g.IsProjectAllowed(canonical) {
			return "", pathPolicyErrorf("project %q is not in allowed_projects", canonical)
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
		return "", pathInvalidError("path contains null byte")
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" || trimmed == "." {
		if !g.allowedProjects.IsUnrestricted() {
			return "", pathInvalidError("path must specify an allowed <host>/<owner>/<repo> project when allowed_projects is configured")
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
		return "", pathPolicyErrorf("path %q escapes workspace root", target)
	}
	if isReviewWorktreePath(g.root, resolved) {
		return "", pathPolicyErrorf("path %q is inside the reserved review worktree directory", target)
	}

	if !g.allowedProjects.IsUnrestricted() {
		if resolved == g.root {
			return "", pathPolicyError("workspace root cannot be targeted directly when allowed_projects is configured")
		}
		projID := g.ProjectID(resolved)
		if projID == "" {
			return "", pathInvalidErrorf("path %q must target a <host>/<owner>/<repo> repository when allowed_projects is configured", target)
		}
		if !g.IsProjectAllowed(projID) {
			return "", pathPolicyErrorf("project %q is not in allowed_projects", projID)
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
		return "", pathInvalidErrorf("ambiguous workspace alias %q matches multiple repositories; use canonical <host>/<owner>/<repo> path", seg0)
	}
	if !ok {
		// Fall back to literal path only if a top-level directory with that exact name exists.
		if _, err := os.Stat(filepath.Join(g.root, seg0)); err == nil {
			return rel, nil
		}
		return "", pathInvalidErrorf("unknown workspace alias %q", seg0)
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
	entry := g.getAliasCache()
	out := make(map[string]struct{}, len(entry.ambiguous))
	for k := range entry.ambiguous {
		out[k] = struct{}{}
	}
	return out
}

func (g *PathGuard) lookupAlias(alias string) (string, bool, bool) {
	entry := g.getAliasCache()
	if _, amb := entry.ambiguous[alias]; amb {
		return "", true, false
	}
	canonical, found := entry.aliases[alias]
	if !found {
		//Why: Refresh once on an unknown alias so newly cloned repositories are
		// discoverable immediately even before the cache TTL expires.
		entry = g.refreshAliasCache()
		if _, amb := entry.ambiguous[alias]; amb {
			return "", true, false
		}
		canonical, found = entry.aliases[alias]
	}
	return canonical, false, found
}

// getAliasCache returns a cached workspace-alias index when TTL and directory
// fingerprints (root/host/owner mtime, size, and Unix nlink) are unchanged,
// avoiding O(repos) os.ReadDir walks on every tool invocation while detecting
// newly added/removed host, owner, or repository directories immediately.
func (g *PathGuard) getAliasCache() *aliasCacheEntry {
	g.aliasMu.RLock()
	cached := g.aliasCache
	g.aliasMu.RUnlock()
	if cached != nil && time.Since(cached.scannedAt) < aliasCacheTTL && isAliasCacheFresh(cached) {
		return cached
	}
	return g.refreshAliasCache()
}

func (g *PathGuard) refreshAliasCache() *aliasCacheEntry {
	aliases, ambiguous, dirStats := g.scanAliasesWithStats()
	entry := &aliasCacheEntry{
		aliases:   aliases,
		ambiguous: ambiguous,
		dirStats:  dirStats,
		scannedAt: time.Now(),
	}
	g.aliasMu.Lock()
	g.aliasCache = entry
	g.aliasMu.Unlock()
	return entry
}

func statDirFingerprint(path string) (dirFingerprint, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.IsDir() {
		return dirFingerprint{}, false
	}
	return dirFingerprint{
		mtimeNano: info.ModTime().UnixNano(),
		size:      info.Size(),
		nlink:     fileNlink(info),
	}, true
}

func isAliasCacheFresh(entry *aliasCacheEntry) bool {
	if entry == nil || len(entry.dirStats) == 0 {
		return false
	}
	for dirPath, prev := range entry.dirStats {
		cur, ok := statDirFingerprint(dirPath)
		if !ok || cur != prev {
			return false
		}
	}
	return true
}

func (g *PathGuard) scanAliases() (map[string]string, map[string]struct{}) {
	aliases, ambiguous, _ := g.scanAliasesWithStats()
	return aliases, ambiguous
}

func (g *PathGuard) scanAliasesWithStats() (map[string]string, map[string]struct{}, map[string]dirFingerprint) {
	result := make(map[string]string)
	ambiguous := make(map[string]struct{})
	dirStats := make(map[string]dirFingerprint)
	if fp, ok := statDirFingerprint(g.root); ok {
		dirStats[g.root] = fp
	}
	hosts, err := os.ReadDir(g.root)
	if err != nil {
		return result, ambiguous, dirStats
	}
	for _, hostEntry := range hosts {
		host := hostEntry.Name()
		if !hostEntry.IsDir() || strings.HasPrefix(host, ".") {
			continue
		}
		hostPath := filepath.Join(g.root, host)
		if fp, ok := statDirFingerprint(hostPath); ok {
			dirStats[hostPath] = fp
		}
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
			if fp, ok := statDirFingerprint(ownerPath); ok {
				dirStats[ownerPath] = fp
			}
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
	return result, ambiguous, dirStats
}

// Open validates target and opens it through an fd-pinned os.Root confined to the
// target's repository root (when inside a <host>/<owner>/<repo> project) or the
// workspace root otherwise. Using os.OpenRoot eliminates symlink-swap TOCTOU races
// between path validation and file open.
func (g *PathGuard) Open(target string) (*os.File, string, error) {
	return g.openConfined(target, true)
}

// OpenWithinRoot opens target confined directly to g.root without inferring a 3-segment
// <host>/<owner>/<repo> project root. Use for flat roots such as shared inbox/outbox where
// valid asset paths may have 3 segments (e.g. a/b/c.txt).
func (g *PathGuard) OpenWithinRoot(target string) (*os.File, string, error) {
	return g.openConfined(target, false)
}

func (g *PathGuard) openConfined(target string, narrowToProject bool) (*os.File, string, error) {
	resolved, err := g.Resolve(target)
	if err != nil {
		return nil, "", err
	}
	//Why: Reject .git metadata segments across the entire root-relative path BEFORE narrowing
	// baseRoot to ProjectID(resolved); otherwise paths like github.com/org/.git/config hide
	// the .git segment inside baseRoot and bypass both the segment check and isSameAsGitConfigFD.
	relFromRoot, err := filepath.Rel(g.root, resolved)
	if err != nil || relFromRoot == ".." || strings.HasPrefix(relFromRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relFromRoot) {
		return nil, "", pathPolicyErrorf("path %q is outside confined root", target)
	}
	if HasGitMetadataSegment(relFromRoot) {
		return nil, "", pathPolicyErrorf("path %q accesses protected .git metadata", target)
	}

	baseRoot := g.root
	if narrowToProject {
		if proj := g.ProjectID(resolved); proj != "" {
			baseRoot = filepath.Join(g.root, filepath.FromSlash(proj))
		}
	}
	rel, err := filepath.Rel(baseRoot, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, "", pathPolicyErrorf("path %q is outside confined root", target)
	}
	if rel == "." {
		return nil, "", pathInvalidErrorf("path %q is a directory (not a regular file)", target)
	}
	//Why: Walk from the trusted workspace root g.root segment-by-segment before deriving
	// SafeRoot from the same pinned fd so an ancestor symlink swap on <root>/<host>/<owner>
	// cannot escape workspace confinement.
	pinnedBase, err := OpenSafeOSRootUnderBase(g.root, baseRoot)
	if err != nil {
		return nil, "", fmt.Errorf("open confined root for %q: %w", target, err)
	}
	defer func() { _ = pinnedBase.Close() }()

	safeRoot, err := SafeRootFromOSRoot(pinnedBase, baseRoot)
	if err != nil {
		return nil, "", fmt.Errorf("derive safe root for %q: %w", target, err)
	}
	defer func() { _ = safeRoot.Close() }()

	f, err := OpenReadOnlyInRoot(safeRoot, filepath.ToSlash(rel), SafeOpenOptions{
		RejectSymlinks:  true,
		DenyGitMetadata: true,
		RegularOnly:     true,
	})
	if err != nil {
		return nil, "", err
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
		return "", pathInvalidErrorf("path %q is not a directory", target)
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
	return len(parts) > 0 && strings.EqualFold(NormalizePathSegment(parts[0]), reviewWorktreeDirName)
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
				return "", pathPolicyError("too many symlink levels")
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
