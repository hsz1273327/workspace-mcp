package runtime

import (
	"context"
	"testing"
)

func TestValidateContainerPathAndDirectModeRejection(t *testing.T) {
	if got, err := validateContainerPath("/tmp/sub/../demo.mp3"); err != nil || got != "/tmp/demo.mp3" {
		t.Fatalf("unexpected cleaned container path: %q, err=%v", got, err)
	}
	for _, bad := range []string{"", "relative/path.mp3", "/", "/tmp/bad\x00.mp3"} {
		if _, err := validateContainerPath(bad); err == nil {
			t.Fatalf("expected error for invalid container path %q", bad)
		}
	}

	router := NewRouter(ModeDirect, nil, "devcontainer")
	if _, err := router.ReadContainerFile(context.Background(), "github.com/org/demo", t.TempDir(), "/tmp/demo.mp3", 1024); err == nil {
		t.Fatal("expected ReadContainerFile to reject direct-mode repositories")
	}
}
