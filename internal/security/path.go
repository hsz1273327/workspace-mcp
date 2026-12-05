package security

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// PathGuard confines all filesystem and working-directory operations inside a workspace root.
type PathGuard struct {
	root            string
	allowedProjects map[string]struct{}
}

// NewPathGuard constructs a PathGuard rooted at root, optionally restricted to allowedProjects.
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

	allowed := make(map[string]struct{}, len(allowedProjects))
	for _, p := range allowedProjects {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			allowed[trimmed] = struct{}{}
		}
	}

	return &PathGuard{
		root:            resolvedRoot,
		allowedProjects: allowed,
	}, nil
}

// Root returns the canonicalized workspace root path.
func (g *PathGuard) Root() string {
	return g.root
}

// IsProjectAllowed reports whether projectName is allowed by the configured allowlist.
func (g *PathGuard) IsProjectAllowed(projectName string) bool {
	if len(g.allowedProjects) == 0 {
		return true
	}
	_, ok := g.allowedProjects[projectName]
	return ok
}

// Resolve validates and canonicalizes a relative or absolute path within the workspace boundary.
func (g *PathGuard) Resolve(target string) (string, error) {
	if strings.ContainsRune(target, 0) {
		return "", errors.New("path contains null byte")
	}
	trimmed := strings.TrimSpace(target)
	if trimmed == "" || trimmed == "." {
		if len(g.allowedProjects) > 0 {
			return "", errors.New("path must specify an allowed project when allowed_projects is configured")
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
		rel, err := filepath.Rel(g.root, resolved)
		if err != nil {
			return "", fmt.Errorf("compute relative path: %w", err)
		}
		firstSeg := strings.Split(rel, string(filepath.Separator))[0]
		if !g.IsProjectAllowed(firstSeg) {
			return "", fmt.Errorf("project %q is not in allowed_projects", firstSeg)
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
