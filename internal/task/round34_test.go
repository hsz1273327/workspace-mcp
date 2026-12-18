package task

import (
	"errors"
	"testing"
)

func TestRound34_TailBGAuthorizedChecksBeforeReading(t *testing.T) {
	mgr := NewManager(nil, nil, nil, Limits{})
	defer mgr.Shutdown()

	buf := newLockedBuffer(4096, nil)
	_, _ = buf.Write([]byte("secret-output-from-other-project"))
	mgr.mu.Lock()
	mgr.tasks["bg-secret"] = &bgTask{
		info: BGTaskInfo{
			ID:      "bg-secret",
			Project: "github.com/org/other-repo",
			Status:  BGStatusCompleted,
		},
		buf: buf,
	}
	mgr.mu.Unlock()

	deniedErr := errors.New("denied")
	var seenProject string
	res, err := mgr.TailBGAuthorized("bg-secret", 1024, func(project string) error {
		seenProject = project
		return deniedErr
	})
	if !errors.Is(err, deniedErr) {
		t.Fatalf("expected deniedErr, got res=%+v err=%v", res, err)
	}
	if res != nil {
		t.Fatalf("expected nil result on authorization failure, got %+v", res)
	}
	if seenProject != "github.com/org/other-repo" {
		t.Fatalf("expected authorize callback to receive owning project, got %q", seenProject)
	}

	// Authorized caller succeeds and receives output.
	okRes, err := mgr.TailBGAuthorized("bg-secret", 1024, func(project string) error {
		return nil
	})
	if err != nil {
		t.Fatalf("expected authorized TailBGAuthorized to succeed, got %v", err)
	}
	if okRes.Output != "secret-output-from-other-project" {
		t.Fatalf("unexpected output: %q", okRes.Output)
	}
}
