package task

import (
	"os/exec"
	goruntime "runtime"
	"sync"
	"testing"

	"github.com/hsz1273327/workspace-mcp/internal/procutil"
	"github.com/hsz1273327/workspace-mcp/internal/runtime"
)

func TestAbortUnregisteredBGTaskInvokesBeforeReapBeforeWaitR7(t *testing.T) {
	var cmd *exec.Cmd
	if goruntime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", "ping -n 30 127.0.0.1 >nul")
	} else {
		cmd = exec.Command("sleep", "30")
	}
	procutil.ConfigureManagedProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("cmd.Start: %v", err)
	}

	var (
		mu     sync.Mutex
		events []string
	)
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	bt := &bgTask{
		info: BGTaskInfo{
			ID:          "bg-abort-r7",
			RuntimeMode: runtime.ModeDirect,
		},
		cmd: cmd,
	}
	bt.beforeReap = func() {
		bt.mu.Lock()
		alreadyReaped := bt.reaped
		bt.mu.Unlock()
		if alreadyReaped {
			t.Errorf("beforeReap observed bt.reaped == true")
		}
		record("beforeReap")
	}
	bt.onReaped = func() {
		record("onReaped")
	}
	bt.onComplete = func(_ BGStatus) {
		record("onComplete")
	}

	abortUnregisteredBGTask(bt)

	if len(events) != 3 || events[0] != "beforeReap" || events[1] != "onReaped" || events[2] != "onComplete" {
		t.Fatalf("hook order = %v, want [beforeReap onReaped onComplete]", events)
	}
	if !bt.reaped {
		t.Fatalf("bt.reaped = false after abortUnregisteredBGTask, want true")
	}
}
