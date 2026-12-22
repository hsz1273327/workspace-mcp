package subagent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSanitizeDirectSubagentEnv_AllowlistAndProxyUserinfo_R19(t *testing.T) {
	raw := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"LANG=en_US.UTF-8",
		"LC_ALL=C.UTF-8",
		"TZ=UTC",
		"NO_PROXY=localhost,127.0.0.1",
		"HTTP_PROXY=http://127.0.0.1:7890",
		"HTTPS_PROXY=http://alice:supersecret@proxy.internal:8080",
		"ALL_PROXY=socks5://user:pass@10.0.0.1:1080",
		"http_proxy=http://127.0.0.1:7891",
		"SSH_AUTH_SOCK=/tmp/ssh-agent.sock",
		"DOCKER_HOST=unix:///var/run/docker.sock",
		"DOCKER_CONFIG=/root/.docker",
		"GIT_ASKPASS=/usr/local/bin/git-askpass",
		"KUBECONFIG=/home/user/.kube/config",
		"HOME=/home/host-user",
		"XDG_RUNTIME_DIR=/run/user/1000",
		"CUSTOM_AMBIENT_VAR=leak",
	}
	got := sanitizeDirectSubagentEnv(raw)
	envMap := make(map[string]string, len(got))
	for _, entry := range got {
		k, v, ok := strings.Cut(entry, "=")
		if !ok {
			t.Fatalf("unexpected env entry without '=': %q", entry)
		}
		envMap[k] = v
	}

	for _, wantKey := range []string{"PATH", "LANG", "LC_ALL", "TZ", "NO_PROXY", "HTTP_PROXY", "http_proxy"} {
		if _, ok := envMap[wantKey]; !ok {
			t.Fatalf("expected allowlisted env %q to be preserved, got %v", wantKey, envMap)
		}
	}
	for _, forbidden := range []string{
		"HTTPS_PROXY",
		"ALL_PROXY",
		"SSH_AUTH_SOCK",
		"DOCKER_HOST",
		"DOCKER_CONFIG",
		"GIT_ASKPASS",
		"KUBECONFIG",
		"HOME",
		"XDG_RUNTIME_DIR",
		"CUSTOM_AMBIENT_VAR",
	} {
		if v, ok := envMap[forbidden]; ok {
			t.Fatalf("expected sensitive/non-allowlisted env %q to be stripped, got %q", forbidden, v)
		}
	}
}

func TestCaptureWorkspaceSnapshot_BoundedHashPerFileAndTotal_R19(t *testing.T) {
	origPerFile := maxSnapshotHashFileBytes
	origTotal := maxSnapshotHashTotalBytes
	t.Cleanup(func() {
		maxSnapshotHashFileBytes = origPerFile
		maxSnapshotHashTotalBytes = origTotal
	})

	t.Run("per_file_cap_fails_fast", func(t *testing.T) {
		maxSnapshotHashFileBytes = 1024
		maxSnapshotHashTotalBytes = 4096

		repo := t.TempDir()
		big := filepath.Join(repo, "big.bin")
		if err := os.WriteFile(big, bytes.Repeat([]byte("a"), 2048), 0o644); err != nil {
			t.Fatalf("write big file: %v", err)
		}
		if _, err := CaptureWorkspaceSnapshot(repo); err == nil {
			t.Fatal("expected CaptureWorkspaceSnapshot to fail closed when file exceeds maxSnapshotHashFileBytes")
		}
	})

	t.Run("aggregate_hash_budget_fails_closed", func(t *testing.T) {
		maxSnapshotHashFileBytes = 2048
		maxSnapshotHashTotalBytes = 3000

		repo := t.TempDir()
		for _, name := range []string{"a.bin", "b.bin"} {
			if err := os.WriteFile(filepath.Join(repo, name), bytes.Repeat([]byte("x"), 1800), 0o644); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}
		if _, err := CaptureWorkspaceSnapshot(repo); err == nil {
			t.Fatal("expected CaptureWorkspaceSnapshot to fail closed when aggregate bytes exceed maxSnapshotHashTotalBytes")
		}
	})

	t.Run("post_run_oversized_file_triggers_emergency_recovery", func(t *testing.T) {
		maxSnapshotHashFileBytes = 1024
		maxSnapshotHashTotalBytes = 4096

		repo := t.TempDir()
		keepPath := filepath.Join(repo, "keep.txt")
		if err := os.WriteFile(keepPath, []byte("baseline\n"), 0o644); err != nil {
			t.Fatalf("write keep.txt: %v", err)
		}
		snap, err := CaptureWorkspaceSnapshot(repo)
		if err != nil {
			t.Fatalf("CaptureWorkspaceSnapshot: %v", err)
		}

		// Simulate a rogue subagent creating an oversized sparse file outside writable_paths.
		rogue := filepath.Join(repo, "rogue_sparse.bin")
		f, err := os.Create(rogue)
		if err != nil {
			t.Fatalf("create rogue sparse file: %v", err)
		}
		if err := f.Truncate(10 * 1024 * 1024); err != nil {
			_ = f.Close()
			t.Fatalf("truncate sparse file: %v", err)
		}
		_ = f.Close()

		audit, err := EnforceWritePolicy(snap, repo, []string{"docs/**"}, nil)
		if err == nil {
			t.Fatalf("expected EnforceWritePolicy to fail closed on oversized post-run file, got audit=%+v", audit)
		}
		if audit == nil || !audit.PolicyViolation {
			t.Fatalf("expected PolicyViolation=true, got %+v", audit)
		}
		if _, statErr := os.Lstat(rogue); !os.IsNotExist(statErr) {
			t.Fatalf("expected oversized rogue file to be swept by emergency recovery, statErr=%v", statErr)
		}
	})
}
