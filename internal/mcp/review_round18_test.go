package mcp

import (
	"context"
	"net/http"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
	"github.com/hsz1273327/workspace-mcp/internal/workspace"
)

func TestResolveOrCloneReviewRepoRejectsForbiddenProjectEvenWithRepoURL(t *testing.T) {
	wsRoot := t.TempDir()
	guard, err := security.NewPathGuard(wsRoot, config.AllowlistFromSlice([]string{"github.com/acme/allowed"}))
	if err != nil {
		t.Fatal(err)
	}
	deps := Dependencies{
		Workspace: workspace.NewService(guard),
	}

	_, _, status, err := resolveOrCloneReviewRepo(context.Background(), deps, ReviewHTTPRequest{
		Project: "github.com/acme/forbidden",
		RepoURL: "https://github.com/acme/allowed.git",
	})
	if err == nil {
		t.Fatal("expected error when project is forbidden even though repo_url is allowed")
	}
	if status != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 Forbidden, got %d (err=%v)", status, err)
	}
}
