package subagent

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// IssueRunSpec is a decoupled single-issue execution specification reserved for
// interactive role runs (v0.5.0) and future unattended orchestration (v0.6.0 #131).
type IssueRunSpec struct {
	QueueID       string        `json:"queue_id,omitempty"`
	Project       string        `json:"project"`
	WorkDir       string        `json:"work_dir"`
	Role          string        `json:"role,omitempty"`
	IssueNumber   int           `json:"issue_number,omitempty"`
	Prompt        string        `json:"prompt"`
	WritablePaths []string      `json:"writable_paths,omitempty"`
	ExecMode      string        `json:"exec_mode,omitempty"`
	Timeout       time.Duration `json:"timeout,omitempty"`
}

// IssueRunResult captures the structured terminal state of a role-scoped subagent run.
type IssueRunResult struct {
	QueueID         string   `json:"queue_id,omitempty"`
	TaskID          string   `json:"task_id"`
	Role            string   `json:"role,omitempty"`
	Status          string   `json:"status"`
	ExitCode        int      `json:"exit_code"`
	PolicyViolation bool     `json:"policy_violation"`
	ViolatedPaths   []string `json:"violated_paths,omitempty"`
	RolledBackPaths []string `json:"rolled_back_paths,omitempty"`
	AllowedPaths    []string `json:"allowed_paths,omitempty"`
	Summary         string   `json:"summary,omitempty"`
}

// ResolvedRolePolicy holds the effective routing and write-boundary policy for a dispatch run.
type ResolvedRolePolicy struct {
	RoleName      string
	Model         string
	Provider      string
	ExtraArgs     []string
	ExecMode      string
	WritablePaths []string
	DeniedPaths   []string
	SystemPrompt  string
	Timeout       time.Duration
	EnforceScope  bool
}

// ResolveRolePolicy resolves the effective role configuration and validates any caller
// writable_paths override against allow_write_override and denied_paths.
func ResolveRolePolicy(cfg config.SubagentConfig, roleName string, overrideWritable []string) (*ResolvedRolePolicy, error) {
	trimmedRole := strings.TrimSpace(roleName)
	if len(cfg.Roles) == 0 {
		if trimmedRole != "" {
			return nil, fmt.Errorf("unknown subagent role %q (no subagent.roles configured)", trimmedRole)
		}
		if len(overrideWritable) > 0 {
			denied := []string{".git", ".git/**", "**/.git", "**/.git/**"}
			overrideDenied := []string{".git", ".git/**"}
			cleaned := make([]string, 0, len(overrideWritable))
			for _, raw := range overrideWritable {
				p := strings.TrimSpace(raw)
				if err := security.ValidateRelativeGlob(p); err != nil {
					return nil, fmt.Errorf("invalid writable_paths entry %q: %w", raw, err)
				}
				if matchesRoleAnyGlob(p, denied) || overlapsRoleAnyGlob(p, overrideDenied) {
					return nil, fmt.Errorf("writable_paths override %q conflicts with protected .git denied_paths", raw)
				}
				cleaned = append(cleaned, p)
			}
			return &ResolvedRolePolicy{
				WritablePaths: cleaned,
				DeniedPaths:   denied,
				EnforceScope:  true,
			}, nil
		}
		return &ResolvedRolePolicy{}, nil
	}

	if trimmedRole == "" {
		names := make([]string, 0, len(cfg.Roles))
		for k := range cfg.Roles {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("subagent.roles is configured; specify role (available: %s)", strings.Join(names, ", "))
	}

	roleCfg, ok := cfg.Roles[trimmedRole]
	if !ok {
		names := make([]string, 0, len(cfg.Roles))
		for k := range cfg.Roles {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("unknown subagent role %q (available: %s)", trimmedRole, strings.Join(names, ", "))
	}

	for _, raw := range roleCfg.WritablePaths {
		if err := security.ValidateRelativeGlob(raw); err != nil {
			return nil, fmt.Errorf("role %q has invalid writable_paths entry %q: %w", trimmedRole, raw, err)
		}
	}
	for _, raw := range roleCfg.DeniedPaths {
		if err := security.ValidateRelativeGlobWithOptions(raw, true); err != nil {
			return nil, fmt.Errorf("role %q has invalid denied_paths entry %q: %w", trimmedRole, raw, err)
		}
	}
	denied := make([]string, 0, len(roleCfg.DeniedPaths)+2)
	denied = append(denied, ".git", ".git/**", "**/.git", "**/.git/**")
	denied = append(denied, roleCfg.DeniedPaths...)
	//Why: Keep "**/.git/**" out of glob-overlap checks so valid narrow recursive overrides
	// (e.g. "internal/helper/**") are not false-rejected; explicit .git segments are blocked by
	// security.ValidateRelativeGlob and runtime EnforceWritePolicy still protects all nested .git dirs.
	overrideDenied := make([]string, 0, len(roleCfg.DeniedPaths)+2)
	overrideDenied = append(overrideDenied, ".git", ".git/**")
	overrideDenied = append(overrideDenied, roleCfg.DeniedPaths...)

	writable := append([]string(nil), roleCfg.WritablePaths...)
	if len(overrideWritable) > 0 {
		if !roleCfg.AllowWriteOverride {
			return nil, fmt.Errorf("role %q does not permit writable_paths override (allow_write_override=false)", trimmedRole)
		}
		cleaned := make([]string, 0, len(overrideWritable))
		for _, raw := range overrideWritable {
			p := strings.TrimSpace(raw)
			if err := security.ValidateRelativeGlob(p); err != nil {
				return nil, fmt.Errorf("invalid writable_paths override %q: %w", raw, err)
			}
			if matchesRoleAnyGlob(p, denied) || overlapsRoleAnyGlob(p, overrideDenied) {
				return nil, fmt.Errorf("writable_paths override %q conflicts with role %q denied_paths", raw, trimmedRole)
			}
			cleaned = append(cleaned, p)
		}
		writable = cleaned
	}

	execMode := strings.ToLower(strings.TrimSpace(roleCfg.ExecMode))
	if execMode == "direct" {
		execMode = "subagent"
	}

	return &ResolvedRolePolicy{
		RoleName:      trimmedRole,
		Model:         strings.TrimSpace(roleCfg.Model),
		Provider:      strings.TrimSpace(roleCfg.LLMProvider),
		ExtraArgs:     append([]string(nil), roleCfg.ExtraArgs...),
		ExecMode:      execMode,
		WritablePaths: writable,
		DeniedPaths:   denied,
		SystemPrompt:  strings.TrimSpace(roleCfg.SystemPrompt),
		Timeout:       roleCfg.Timeout.Duration,
		EnforceScope:  true,
	}, nil
}

// WritePolicyAudit records the post-run enforcement outcome.
type WritePolicyAudit struct {
	PolicyViolation bool     `json:"policy_violation"`
	AllowedChanges  []string `json:"allowed_changes,omitempty"`
	ViolatedPaths   []string `json:"violated_paths,omitempty"`
	RolledBackPaths []string `json:"rolled_back_paths,omitempty"`
	UnrestoredPaths []string `json:"unrestored_paths,omitempty"`
}

// FormatWritePolicyFooter renders a clear policy violation footer for task output & notifications.
func FormatWritePolicyFooter(audit *WritePolicyAudit) string {
	if audit == nil || !audit.PolicyViolation {
		return ""
	}
	var b strings.Builder
	if len(audit.UnrestoredPaths) > 0 {
		b.WriteString("\n=== POLICY VIOLATION (INCOMPLETE ROLLBACK) ===\n")
	} else {
		b.WriteString("\n=== POLICY VIOLATION (ROLLED BACK) ===\n")
	}
	b.WriteString("policy_violation: true\n")
	b.WriteString("violated_paths: " + strings.Join(audit.ViolatedPaths, ", ") + "\n")
	b.WriteString("rolled_back_paths: " + strings.Join(audit.RolledBackPaths, ", ") + "\n")
	if len(audit.UnrestoredPaths) > 0 {
		b.WriteString("unrestored_paths: " + strings.Join(audit.UnrestoredPaths, ", ") + "\n")
	}
	return b.String()
}

// FormatWritePolicyErrorFooter renders an explicit fail-closed policy enforcement error
// footer when post-run snapshot capture or rollback cannot complete (e.g. snapshot cap overflow).
func FormatWritePolicyErrorFooter(err error) string {
	if err == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n=== WRITE POLICY ENFORCEMENT FAILED ===\n")
	b.WriteString("policy_violation: true\n")
	b.WriteString("enforcement_error: " + err.Error() + "\n")
	return b.String()
}

// DeriveLandlockRWDirs returns concrete existing directory paths under repoRoot that
// correspond to writableGlobs for Linux Landlock confinement in direct mode.
// Any path traversing or resolving through a symlink (or escaping repoRoot) is rejected
// so repository-controlled symlinks cannot widen Landlock RW access outside the repo.
func DeriveLandlockRWDirs(repoRoot string, writableGlobs []string) []string {
	return DeriveLandlockRWDirsWithDenied(repoRoot, writableGlobs, nil)
}

// DeriveLandlockRWDirsWithDenied is like DeriveLandlockRWDirs but also excludes concrete
// candidate paths that directly match any role denied_paths glob.
func DeriveLandlockRWDirsWithDenied(repoRoot string, writableGlobs, deniedGlobs []string) []string {
	realRepoRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		realRepoRoot = filepath.Clean(repoRoot)
	} else {
		realRepoRoot = filepath.Clean(realRepoRoot)
	}
	repoPrefix := realRepoRoot + string(filepath.Separator)
	overlapDenied := filterSyntheticGitDeniedGlobs(deniedGlobs)
	hasNonSyntheticDenied := hasNonSyntheticDeniedGlobs(deniedGlobs)
	seen := make(map[string]struct{})
	var dirs []string
	for _, raw := range writableGlobs {
		g := strings.Trim(filepath.ToSlash(strings.TrimSpace(raw)), "/")
		if g == "" {
			continue
		}
		segs := strings.Split(g, "/")
		var concrete []string
		for _, seg := range segs {
			if strings.ContainsAny(seg, "*?[") {
				break
			}
			concrete = append(concrete, seg)
		}
		if len(concrete) == 0 {
			if hasNonSyntheticDenied {
				//Why: Landlock cannot subtract role-configured denied subtrees from an
				// enclosing repoRoot RW rule; fail closed whenever user denied_paths exist,
				// while allowing synthetic-only .git denies to rely on Docker RO overlays and
				// post-run .git snapshot rollback.
				continue
			}
			// Pattern starts with a wildcard (e.g. "**/*_test.go"): Landlock cannot filter by
			// filename glob, so allow repoRoot in Landlock and rely on post-run snapshot rollback.
			return []string{repoRoot}
		}
		// Reject any symlink component from repoRoot down to candidate so a repo-controlled
		// symlink (e.g. docs -> /etc) can never be granted a Landlock RW rule.
		// If a concrete writable target does not exist yet, fall back to its deepest existing
		// ancestor directory (up to repoRoot) so Landlock permits creating new files/dirs there.
		cur := repoRoot
		deepestExisting := repoRoot
		hasInvalid := false
		missingLeaf := false
		var leafInfo fs.FileInfo
		for _, seg := range concrete {
			cur = filepath.Join(cur, seg)
			linfo, lerr := os.Lstat(cur)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					missingLeaf = true
					break
				}
				hasInvalid = true
				break
			}
			if linfo.Mode()&fs.ModeSymlink != 0 {
				hasInvalid = true
				break
			}
			deepestExisting = cur
			leafInfo = linfo
		}
		if hasInvalid {
			continue
		}
		candidate := deepestExisting
		if missingLeaf {
			// Cannot create children under an existing regular file.
			if leafInfo != nil && !leafInfo.IsDir() {
				continue
			}
		} else if leafInfo == nil || (!leafInfo.IsDir() && !leafInfo.Mode().IsRegular()) {
			continue
		}
		realCand, evalErr := filepath.EvalSymlinks(candidate)
		if evalErr != nil {
			continue
		}
		realCand = filepath.Clean(realCand)
		if realCand != realRepoRoot && !strings.HasPrefix(realCand, repoPrefix) {
			continue
		}
		if len(deniedGlobs) > 0 {
			if realCand == realRepoRoot {
				if hasNonSyntheticDenied {
					//Why: Falling back to repoRoot for a missing concrete leaf would expose
					// role-configured denied subtrees to writes in Landlock; fail closed.
					continue
				}
			} else {
				relCand := filepath.ToSlash(strings.TrimPrefix(realCand, repoPrefix))
				if matchesRoleAnyGlob(relCand, deniedGlobs) {
					continue
				}
				//Why: Exclude enclosing directories whenever any denied glob lies beneath
				// them, because Landlock cannot carve out read-only exceptions inside an RW dir.
				if leafInfo != nil && leafInfo.IsDir() && len(overlapDenied) > 0 && overlapsRoleAnyGlob(relCand+"/**", overlapDenied) {
					continue
				}
			}
		}
		if _, ok := seen[candidate]; !ok {
			seen[candidate] = struct{}{}
			dirs = append(dirs, candidate)
		}
	}
	sort.Strings(dirs)
	return dirs
}

// deriveConcreteDeniedPaths resolves concrete non-symlink existing files or directories
// under repoRoot named by deniedGlobs so Docker scoped mounts can overlay them read-only.
func deriveConcreteDeniedPaths(repoRoot string, deniedGlobs []string) []string {
	realRepoRoot, err := filepath.EvalSymlinks(repoRoot)
	if err != nil {
		realRepoRoot = filepath.Clean(repoRoot)
	} else {
		realRepoRoot = filepath.Clean(realRepoRoot)
	}
	repoPrefix := realRepoRoot + string(filepath.Separator)
	seen := make(map[string]struct{})
	var out []string
	for _, raw := range deniedGlobs {
		g := strings.Trim(filepath.ToSlash(strings.TrimSpace(raw)), "/")
		if g == "" {
			continue
		}
		segs := strings.Split(g, "/")
		var concrete []string
		for _, seg := range segs {
			if strings.ContainsAny(seg, "*?[") {
				break
			}
			concrete = append(concrete, seg)
		}
		if len(concrete) == 0 {
			continue
		}
		cur := repoRoot
		valid := true
		var leafInfo fs.FileInfo
		for _, seg := range concrete {
			cur = filepath.Join(cur, seg)
			linfo, lerr := os.Lstat(cur)
			if lerr != nil || linfo.Mode()&fs.ModeSymlink != 0 {
				valid = false
				break
			}
			leafInfo = linfo
		}
		if !valid || leafInfo == nil || (!leafInfo.IsDir() && !leafInfo.Mode().IsRegular()) {
			continue
		}
		realCand, evalErr := filepath.EvalSymlinks(cur)
		if evalErr != nil {
			continue
		}
		realCand = filepath.Clean(realCand)
		if realCand == realRepoRoot || !strings.HasPrefix(realCand, repoPrefix) {
			continue
		}
		if _, ok := seen[cur]; !ok {
			seen[cur] = struct{}{}
			out = append(out, cur)
		}
	}
	sort.Strings(out)
	return out
}

func matchesRoleAnyGlob(relPath string, globs []string) bool {
	return security.MatchAnyGlob(globs, relPath)
}

// overlapsRoleAnyGlob reports whether a writable glob pattern can match any path also
// matched by any glob in denied.
func overlapsRoleAnyGlob(pattern string, denied []string) bool {
	return security.OverlapsAnyGlob(pattern, denied)
}

// filterSyntheticGitDeniedGlobs drops only the two synthetic wildcard patterns
// ("**/.git" and "**/.git/**") injected by ResolveRolePolicy, which syntactically
// overlap every "<dir>/**" subtree, while preserving ".git", ".git/**", and all
// role-configured denied globs.
func filterSyntheticGitDeniedGlobs(deniedGlobs []string) []string {
	out := make([]string, 0, len(deniedGlobs))
	for _, dg := range deniedGlobs {
		norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(dg)), "/")
		if norm == "**/.git" || norm == "**/.git/**" {
			continue
		}
		out = append(out, dg)
	}
	return out
}

// hasNonSyntheticDeniedGlobs reports whether deniedGlobs contains any pattern other than
// the four synthetic .git deny globs always injected by ResolveRolePolicy.
func hasNonSyntheticDeniedGlobs(deniedGlobs []string) bool {
	for _, dg := range deniedGlobs {
		norm := strings.Trim(filepath.ToSlash(strings.TrimSpace(dg)), "/")
		if norm == "" || norm == ".git" || norm == ".git/**" || norm == "**/.git" || norm == "**/.git/**" {
			continue
		}
		return true
	}
	return false
}

// Why: Use case-insensitive .git segment matching so case-insensitive filesystems
// (macOS/Windows) cannot bypass metadata write protection via paths like .GIT/config.
func hasGitMetadataSegment(rel string) bool {
	return security.HasGitMetadataSegment(strings.TrimSpace(rel))
}
