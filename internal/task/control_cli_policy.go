package task

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hsz1273327/workspace-mcp/internal/errcode"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

// ControlCLIPolicyMode is retained for backward-compatible YAML configuration loading.
type ControlCLIPolicyMode string

const (
	ControlCLIPolicyAllowlist ControlCLIPolicyMode = "allowlist"
	ControlCLIPolicyDenylist  ControlCLIPolicyMode = "denylist"
)

// ControlCLIPolicy configures control-plane workflow policies (GitCommitPolicy and
// ForgeWorkflow). Legacy free-form CLI allowlist/denylist fields are retained on the
// struct only for backward-compatible config deserialization after retiring run_control_cli.
//
// Why: Control-plane Git, GitHub (gh), and Gitea (tea) operations are now exposed solely
// through the strongly-typed git_workflow and forge_workflow tools, eliminating heuristic
// raw-argument parsing.
type ControlCLIPolicy struct {
	PolicyMode                ControlCLIPolicyMode
	AllowedCLIs               []string
	AllowedGitGlobalFlags     []string
	AllowedGitSubcommands     []string
	AllowedGHSubcommands      []string
	AllowedTeaSubcommands     []string
	ExtraDeniedGitFlags       []string
	ExtraDeniedGitSubcommands []string
	GitCommitPolicy           GitCommitPolicy
	ForgeWorkflow             ForgeWorkflowPolicy
}

// DefaultControlCLIPolicy returns the default control-plane workflow policy.
func DefaultControlCLIPolicy() ControlCLIPolicy {
	return ControlCLIPolicy{
		PolicyMode: ControlCLIPolicyAllowlist,
	}
}

type compiledControlCLIPolicy struct {
	gitCommitPolicy GitCommitPolicy
	forgeWorkflow   ForgeWorkflowPolicy
}

func compileControlCLIPolicy(p ControlCLIPolicy) *compiledControlCLIPolicy {
	return &compiledControlCLIPolicy{
		gitCommitPolicy: p.GitCommitPolicy,
		forgeWorkflow:   p.ForgeWorkflow,
	}
}

// isOutsideWorkspaceFilePathInDir reports whether raw is an absolute path, home-relative
// path, parent-traversal path, or symlink escaping workDir.
func isOutsideWorkspaceFilePathInDir(raw, workDir string) (bool, string) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return false, ""
	}
	if v == "-" {
		return true, "must not be '-'"
	}
	if filepath.IsAbs(v) || strings.HasPrefix(v, "~") {
		return true, "must be a relative path inside the repository workspace"
	}
	//Why: Reject any raw '..' segment before filepath.Clean so paths like 'symlink/../target'
	// cannot pass lexical validation and then traverse a symlink differently in Git.
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true, "must not contain '..' parent traversal segments"
		}
	}
	clean := filepath.Clean(v)
	slashed := filepath.ToSlash(clean)
	if slashed == ".." || strings.HasPrefix(slashed, "../") {
		return true, "must not escape the repository workspace"
	}
	if workDir == "" {
		return false, ""
	}
	rootDir := filepath.Clean(workDir)
	if resolved, err := filepath.EvalSymlinks(rootDir); err == nil {
		rootDir = resolved
	}
	if slashed != "." {
		parts := strings.Split(slashed, "/")
		cur := rootDir
		for _, part := range parts {
			if part == "" || part == "." {
				continue
			}
			cur = filepath.Join(cur, part)
			fi, err := os.Lstat(cur)
			if err != nil {
				if os.IsNotExist(err) {
					break
				}
				return true, "could not verify path containment"
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return true, "must not traverse or target symlinks"
			}
		}
	}
	rel, err := filepath.Rel(rootDir, filepath.Join(rootDir, clean))
	if err != nil {
		return true, "could not verify path containment"
	}
	relSlashed := filepath.ToSlash(rel)
	if relSlashed == ".." || strings.HasPrefix(relSlashed, "../") {
		return true, "must not escape the repository workspace"
	}
	return false, ""
}

func buildProjectGitScopePolicy(expectedHost string, creds *ControlCredentials) cloneHostPolicy {
	var insecureHosts []string
	if creds != nil {
		insecureHosts = creds.InsecureGitHosts()
	}
	allowLoopback := isLoopbackCloneHost(hostWithoutPort(expectedHost))
	return newCloneHostPolicy([]string{expectedHost}, insecureHosts, allowLoopback)
}

func validateGitRemoteURLMatchesProject(rawURL, project, expectedHost, expectedSlug string, policy cloneHostPolicy) error {
	urlHost, urlOwner, urlRepo, _, err := parseCanonicalCloneURLWithPolicy(rawURL, policy)
	if err != nil {
		return errcode.Newf(errcode.PolicyBlocked, "blocked unparseable, insecure, or cross-project git remote URL %q for project %q", rawURL, project)
	}
	urlSlug := strings.ToLower(urlOwner + "/" + urlRepo)
	//Why: parseCanonicalCloneURLWithPolicy strips ports from urlHost; when expectedHost
	// explicitly includes a port (e.g. gitea.internal:3000), compare against host:port.
	hostMatched := strings.ToLower(urlHost) == expectedHost
	if !hostMatched && hostWithoutPort(expectedHost) != expectedHost {
		if fullHost := extractGitRemoteHostPort(rawURL); fullHost != "" {
			hostMatched = strings.EqualFold(fullHost, expectedHost)
		}
	}
	if !hostMatched || urlSlug != expectedSlug {
		return errcode.Newf(errcode.PolicyBlocked, "blocked cross-repository git remote URL %q for project %q: run inside the target repository work_dir instead", rawURL, project)
	}
	return nil
}

// validateRepoRemotesMatchProject verifies that every configured remote URL/pushurl in
// workDir's .git/config belongs to the resolved canonical project (<host>/<owner>/<repo>).
//
// Why: Both git remote sync (`fetch`/`pull`/`push`) and forge CLIs (`gh`/`tea`) read
// `.git/config` remotes to determine the target repository; validating all configured
// remotes fail-closed prevents a repo-scoped client from tampering with `.git/config`
// to reach another repository with control-plane credentials.
func validateRepoRemotesMatchProject(workDir, project string, creds *ControlCredentials) error {
	if strings.TrimSpace(workDir) == "" {
		return errcode.Newf(errcode.PolicyBlocked, "blocked control-plane operation: empty working directory for project %q", project)
	}
	expectedHost, owner, repo, splitErr := splitHostOwnerRepo(project)
	if splitErr != nil {
		return wrapErrCode(errcode.PolicyBlocked, "blocked control-plane operation: invalid canonical project", fmt.Errorf("blocked control-plane operation: invalid canonical project %q: %w", project, splitErr))
	}
	expectedHost = strings.ToLower(expectedHost)
	expectedSlug := strings.ToLower(owner + "/" + repo)
	policy := buildProjectGitScopePolicy(expectedHost, creds)

	entries, err := security.ExtractRepoRemoteURLs(workDir)
	if err != nil {
		return wrapErrCode(errcode.PolicyBlocked, "blocked control-plane operation: failed to inspect repository remotes", fmt.Errorf("blocked control-plane operation: failed to inspect repository remotes for %q: %w", project, err))
	}
	for _, entry := range entries {
		if err := validateGitRemoteURLMatchesProject(entry.Value, project, expectedHost, expectedSlug, policy); err != nil {
			return fmt.Errorf("blocked remote %q (%s=%q) outside project %q: %w", entry.RemoteName, entry.Key, entry.Value, project, err)
		}
	}
	return nil
}
