package subagent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
	"github.com/hsz1273327/workspace-mcp/internal/security"
)

func TestReclaimIdle_RetainsTrackedContainerOnRmFailureThenRetries_R16(t *testing.T) {
	tmp := t.TempDir()
	failFlag := filepath.Join(tmp, "fail_rm")
	if err := os.WriteFile(failFlag, []byte("1"), 0o644); err != nil {
		t.Fatalf("write failFlag: %v", err)
	}
	fakeDocker := filepath.Join(tmp, "docker")
	script := "#!/bin/sh\nif [ \"$1\" = \"rm\" ] && [ -f \"" + failFlag + "\" ]; then echo 'transient daemon error' >&2; exit 1; fi\nexit 0\n"
	if err := os.WriteFile(fakeDocker, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}

	now := time.Now()
	eng := &Engine{
		cfg: config.SubagentConfig{
			IdleTTL: config.Duration{Duration: 5 * time.Minute},
		},
		runtime:      "docker",
		dockerBinary: fakeDocker,
		output:       security.NewOutputProcessor(t.TempDir(), 4096, nil),
		containers: map[string]*managedContainer{
			"idle-ctr": {
				name:     "idle-ctr",
				running:  true,
				lastUsed: now.Add(-10 * time.Minute),
			},
		},
	}

	// First sweep fails docker rm -f -> must return false and keep container tracked for retry.
	if reclaimed := eng.ReclaimIdle(context.Background(), now); reclaimed {
		t.Fatal("expected ReclaimIdle to return false when docker rm -f fails")
	}
	eng.mu.Lock()
	mc, exists := eng.containers["idle-ctr"]
	eng.mu.Unlock()
	if !exists || mc == nil || !mc.running {
		t.Fatalf("expected failed container removal to remain tracked and running for retry, got exists=%v mc=%+v", exists, mc)
	}

	// Clear transient failure -> second sweep must succeed and remove container from map.
	if err := os.Remove(failFlag); err != nil {
		t.Fatalf("remove failFlag: %v", err)
	}
	if reclaimed := eng.ReclaimIdle(context.Background(), now); !reclaimed {
		t.Fatal("expected ReclaimIdle retry to return true after docker rm -f succeeds")
	}
	eng.mu.Lock()
	_, stillExists := eng.containers["idle-ctr"]
	eng.mu.Unlock()
	if stillExists {
		t.Fatal("expected successfully removed container to be deleted from engine map")
	}
}
