package config

import (
	"strings"
	"testing"
	"time"
)

func TestValidatePreviewConfigRejectsSubSecondTTLAndRedisQueryFragment(t *testing.T) {
	base := func() PreviewConfig {
		return PreviewConfig{
			RedisURL:     "redis://127.0.0.1:6379/0",
			PublicURL:    "https://mcp.example.com",
			MaxFileBytes: 1024 * 1024,
			DefaultTTL:   Duration{Duration: time.Minute},
			MaxTTL:       Duration{Duration: 10 * time.Minute},
			DialTimeout:  Duration{Duration: 3 * time.Second},
			IOTimeout:    Duration{Duration: 5 * time.Second},
		}
	}

	if err := validatePreviewConfig(base(), "", "", "https://mcp.example.com", false); err != nil {
		t.Fatalf("valid preview config rejected: %v", err)
	}

	subSec := base()
	subSec.DefaultTTL = Duration{Duration: 500 * time.Millisecond}
	if err := validatePreviewConfig(subSec, "", "", "https://mcp.example.com", false); err == nil || !strings.Contains(err.Error(), "at least 1s") {
		t.Fatalf("expected sub-second default_ttl rejection, got %v", err)
	}

	for _, badURL := range []string{
		"redis://127.0.0.1:6379/0?skip_verify=true",
		"redis://127.0.0.1:6379/0?",
		"redis://127.0.0.1:6379/0#frag",
	} {
		cfg := base()
		cfg.RedisURL = badURL
		if err := validatePreviewConfig(cfg, "", "", "https://mcp.example.com", false); err == nil || !strings.Contains(err.Error(), "query parameters or fragments") {
			t.Fatalf("expected query/fragment rejection for %q, got %v", badURL, err)
		}
	}
}
