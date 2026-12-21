package subagent

import (
	"context"
	"runtime"
	"testing"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/config"
)

func TestR11EngineDrainDetailedNoGoroutineLeakOnTimeout(t *testing.T) {
	wsRoot := t.TempDir()
	eng, err := NewEngine(config.SubagentConfig{
		Enabled: true,
		Runtime: "direct",
	}, wsRoot, nil)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	unreg, err := eng.registerActiveRun(func() {})
	if err != nil {
		t.Fatalf("registerActiveRun: %v", err)
	}
	defer unreg()

	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	before := runtime.NumGoroutine()

	const iterations = 12
	for i := 0; i < iterations; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		runsDrained, _ := eng.DrainDetailed(ctx)
		cancel()
		if runsDrained {
			t.Fatalf("iteration %d: expected DrainDetailed to report runsDrained=false while run is active", i)
		}
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("expected no leaked DrainDetailed waiter goroutines across %d timeouts: before=%d after=%d", iterations, before, after)
	}

	unreg()
	if runsDrained, containersCleaned := eng.DrainDetailed(context.Background()); !runsDrained || !containersCleaned {
		t.Fatalf("expected DrainDetailed after release to report (true, true), got (%v, %v)", runsDrained, containersCleaned)
	}
}
