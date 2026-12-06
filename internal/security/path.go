package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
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
		norm, err := normalizeAllowedEntry(p)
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

func normalizeAllowedEntry(entry string) (string, error) {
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
	if len(parts) < 3 {
		return ""
	}
	return parts[0] + "/" + parts[1] + "/" + parts[2]
}

// IsProjectAllowed reports whether a canonical "<host>/<owner>/<repo>" project ID
// matches the configured allowlist (or returns true when no allowlist is configured).
func (g *PathGuard) IsProjectAllowed(projectID string) bool {
	if len(g.allowedProjects) == 0 {
		return true
	}
	norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(projectID)), "/")
	if len(strings.Split(norm, "/")) < 3 {
		return false
	}
	for _, entry := range g.allowedProjects {
		if norm == entry || strings.HasPrefix(norm, entry+"/") {
			return true
		}
	}
	return false
}

// Resolve validates and canonicalizes a relative or absolute path within the workspace boundary.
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

// resolveWithMissingSuffix evaluates symlinks on the deepest existing ancestor
// and appends any non-existent trailing path components cleanly.
func resolveWithMissingSuffix(path string) (string, error) {
	cleaned := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return resolved, nil
	}

	var missing []string
	cur := cleaned
	for {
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
