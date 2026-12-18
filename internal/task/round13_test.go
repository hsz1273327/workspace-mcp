package task

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestControlCLIPolicy_Round13ClustersAndAbbreviations(t *testing.T) {
	workDir := t.TempDir()

	blockedGit := [][]string{
		{"commit", "--allow-empty", "-sF/etc/passwd"},
		{"commit", "--allow-empty", "-aF", "/etc/passwd"},
		{"commit", "--allow-empty", "--fil=/etc/passwd"},
		{"commit", "--allow-empty", "--fil", "/etc/passwd"},
		{"commit", "--allow-empty", "-st/etc/passwd"},
	}
	for _, args := range blockedGit {
		if err := validateCLIFilePathFlagsInDir("git", args, workDir); err == nil {
			t.Errorf("expected git %v to be blocked, got nil", args)
		}
	}

	blockedGH := [][]string{
		{"api", "repos/o/r/issues", "-X", "POST", "-iF", "body=@/etc/passwd"},
		{"api", "repos/o/r/issues", "-X", "POST", "-iFbody=@/etc/passwd"},
		//Why: gh (pflag) does not support Git-style long-flag prefix abbreviation;
		// exact matching avoids false positives like --notes colliding with --notes-file.
		{"api", "repos/o/r/issues", "-X", "POST", "--field=body=@/etc/passwd"},
	}
	for _, args := range blockedGH {
		if err := validateCLIFilePathFlagsInDir("gh", args, workDir); err == nil {
			t.Errorf("expected gh %v to be blocked, got nil", args)
		}
	}

	allowedGit := [][]string{
		{"commit", "--allow-empty", "-m", "hello"},
		{"commit", "--allow-empty", "--fixup=HEAD"},
		{"commit", "--allow-empty", "-sF", "msg.txt"},
	}
	for _, args := range allowedGit {
		if err := validateCLIFilePathFlagsInDir("git", args, workDir); err != nil {
			t.Errorf("expected git %v to be allowed, got %v", args, err)
		}
	}
}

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
