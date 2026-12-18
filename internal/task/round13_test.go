package task

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestRunRuntimeGC_SkipsIdleDevContainersWhenTTLDisabled(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{})
	res, err := m.RunRuntimeGC(context.Background(), []string{GCScopeIdleDevContainers}, false, 0)
	if err != nil {
		t.Fatalf("RunRuntimeGC: %v", err)
	}
	if len(res.Items) != 1 {
		t.Fatalf("expected 1 item, got %d: %+v", len(res.Items), res.Items)
	}
	item := res.Items[0]
	if item.Scope != GCScopeIdleDevContainers || item.Action != "skipped" {
		t.Fatalf("expected skipped idle_devcontainers item, got %+v", item)
	}
	if !strings.Contains(item.Detail, "disabled") {
		t.Fatalf("expected disabled detail, got %q", item.Detail)
	}

	// Also verify dryRun=true reports skipped when TTL is disabled.
	dryRes, err := m.RunRuntimeGC(context.Background(), []string{GCScopeIdleDevContainers}, true, -time.Second)
	if err != nil {
		t.Fatalf("RunRuntimeGC dry-run: %v", err)
	}
	if len(dryRes.Items) != 1 || dryRes.Items[0].Action != "skipped" {
		t.Fatalf("expected skipped dry-run item when TTL <= 0, got %+v", dryRes.Items)
	}
}
