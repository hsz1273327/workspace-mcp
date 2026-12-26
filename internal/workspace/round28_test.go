package workspace

import (
	"strings"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestRound28ListSharedAssetsOutboxNotConfigured(t *testing.T) {
	root := t.TempDir()
	inboxDir := t.TempDir()
	guard, err := security.NewPathGuard(root, config.AllowlistFromSlice([]string{"*"}))
	if err != nil {
		t.Fatalf("NewPathGuard: %v", err)
	}
	svc := NewService(guard)
	_, err = svc.ListSharedAssets(inboxDir, "", "outbox", 2, 50)
	if err == nil || !strings.Contains(err.Error(), "outbox is not configured") {
		t.Fatalf("expected explicit outbox-not-configured error, got %v", err)
	}
}
