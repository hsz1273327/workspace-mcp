package config

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

func validateControlCLIConfig(cc ControlCLIConfig) error {
	mode := strings.TrimSpace(cc.PolicyMode)
	switch mode {
	case "", "allowlist", "denylist":
	default:
		return fmt.Errorf("invalid execution.control_cli.policy_mode %q (must be allowlist or denylist)", cc.PolicyMode)
	}
	for _, cli := range cc.AllowedCLIs {
		trimmed := strings.TrimSpace(cli)
		if trimmed == "" || strings.ContainsAny(trimmed, "/\\ \t\r\n") {
			return fmt.Errorf("invalid execution.control_cli.allowed_clis entry %q (must be a bare binary name)", cli)
		}
	}
	if err := validateGitCommitPolicyConfig(cc.GitCommitPolicy); err != nil {
		return err
	}
	for _, p := range cc.ForgeWorkflow.ExemptPrefixes {
		if strings.TrimSpace(p) == "" || containsCRLF(p) {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.exempt_prefixes entry %q (must be non-empty single-line prefix)", p)
		}
	}
	if td := strings.TrimSpace(cc.ForgeWorkflow.TemplateDir); td != "" {
		if containsCRLF(td) || strings.ContainsRune(td, 0) || filepath.IsAbs(td) {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.template_dir %q (must be a relative path inside the repository)", cc.ForgeWorkflow.TemplateDir)
		}
		if strings.Contains(td, "..") {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.template_dir %q (must not contain '..')", cc.ForgeWorkflow.TemplateDir)
		}
		cleanTD := filepath.ToSlash(filepath.Clean(td))
		if cleanTD == ".." || strings.HasPrefix(cleanTD, "../") {
			return fmt.Errorf("invalid execution.control_cli.forge_workflow.template_dir %q (must not escape repository root)", cc.ForgeWorkflow.TemplateDir)
		}
	}
	return nil
}

func validateGitCommitPolicyConfig(gcp GitCommitPolicyConfig) error {
	if containsCRLF(gcp.DocsReviewedTrailer) {
		return errors.New("execution.control_cli.git_commit_policy.docs_reviewed_trailer cannot contain CR or LF characters")
	}
	if gcp.DesignDocMaxBytes != nil && *gcp.DesignDocMaxBytes < 0 {
		return errors.New("execution.control_cli.git_commit_policy.design_doc_max_bytes must be >= 0")
	}
	for _, p := range gcp.AllowedBranchPrefixes {
		if strings.TrimSpace(p) == "" || containsCRLF(p) {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.allowed_branch_prefixes entry %q", p)
		}
	}
	for _, g := range gcp.PublicSurfaceGlobs {
		if err := validateRolePathGlob(g, true); err != nil {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.public_surface_globs entry %q: %w", g, err)
		}
	}
	for _, g := range gcp.DocGlobs {
		if err := validateRolePathGlob(g, true); err != nil {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.doc_globs entry %q: %w", g, err)
		}
	}
	for projKey, override := range gcp.Projects {
		if err := validateAllowedProjectEntry(projKey); err != nil {
			return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects key %q: %w", projKey, err)
		}
		if containsCRLF(override.DocsReviewedTrailer) {
			return fmt.Errorf("execution.control_cli.git_commit_policy.projects[%q].docs_reviewed_trailer cannot contain CR or LF characters", projKey)
		}
		if override.DesignDocMaxBytes != nil && *override.DesignDocMaxBytes < 0 {
			return fmt.Errorf("execution.control_cli.git_commit_policy.projects[%q].design_doc_max_bytes must be >= 0", projKey)
		}
		for _, p := range override.AllowedBranchPrefixes {
			if strings.TrimSpace(p) == "" || containsCRLF(p) {
				return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects[%q].allowed_branch_prefixes entry %q", projKey, p)
			}
		}
		for _, g := range override.PublicSurfaceGlobs {
			if err := validateRolePathGlob(g, true); err != nil {
				return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects[%q].public_surface_globs entry %q: %w", projKey, g, err)
			}
		}
		for _, g := range override.DocGlobs {
			if err := validateRolePathGlob(g, true); err != nil {
				return fmt.Errorf("invalid execution.control_cli.git_commit_policy.projects[%q].doc_globs entry %q: %w", projKey, g, err)
			}
		}
	}
	return nil
}
