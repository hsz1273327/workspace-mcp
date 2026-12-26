package config

import (
	"strings"
	"testing"
)

func TestValidateRejectsInvalidWorkspaceAllowedProjectsR19(t *testing.T) {
	invalid := []string{
		"../escape",
		".",
		"github.com/owner/repo/extra",
		"github.com/../repo",
	}
	for _, entry := range invalid {
		cfg := Default()
		cfg.Auth.LocalDevBypass = true
		cfg.Workspace.Root = "/tmp/workspace"
		cfg.Workspace.AllowedProjects = AllowlistFromSlice([]string{entry})
		err := cfg.Validate()
		if err == nil {
			t.Fatalf("expected Config.Validate to reject workspace.allowed_projects entry %q", entry)
		}
		if !strings.Contains(err.Error(), "workspace.allowed_projects") {
			t.Fatalf("expected error to mention workspace.allowed_projects, got: %v", err)
		}
	}
}
