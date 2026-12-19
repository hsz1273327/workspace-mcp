package config

import (
	"strings"
	"testing"
	"time"
)

func TestRound44PreviewMaxFileBytesAndServerTimeouts(t *testing.T) {
	validBase := func() *Config {
		c := Default()
		c.Workspace.Root = t.TempDir()
		c.Auth.LocalDevBypass = true
		return c
	}

	c := validBase()
	c.Preview.MaxFileBytes = MaxPreviewFileBytes
	if err := c.Validate(); err != nil {
		t.Fatalf("expected MaxPreviewFileBytes (%d) allowed, got: %v", MaxPreviewFileBytes, err)
	}

	c = validBase()
	c.Preview.MaxFileBytes = MaxPreviewFileBytes + 1
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "preview.max_file_bytes") {
		t.Fatalf("expected error for preview.max_file_bytes > MaxPreviewFileBytes, got: %v", err)
	}

	// Zero server timeouts remain explicitly allowed (disabled).
	c = validBase()
	c.Server.ReadTimeout = Duration{Duration: 0}
	c.Server.WriteTimeout = Duration{Duration: 0}
	c.Server.IdleTimeout = Duration{Duration: 0}
	if err := c.Validate(); err != nil {
		t.Fatalf("expected zero server timeouts allowed, got: %v", err)
	}

	// Negative server timeouts must be rejected.
	c = validBase()
	c.Server.ReadTimeout = Duration{Duration: -1 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be negative") {
		t.Fatalf("expected error for negative server.read_timeout, got: %v", err)
	}

	c = validBase()
	c.Server.WriteTimeout = Duration{Duration: -1 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be negative") {
		t.Fatalf("expected error for negative server.write_timeout, got: %v", err)
	}

	c = validBase()
	c.Server.IdleTimeout = Duration{Duration: -1 * time.Second}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "cannot be negative") {
		t.Fatalf("expected error for negative server.idle_timeout, got: %v", err)
	}
}
