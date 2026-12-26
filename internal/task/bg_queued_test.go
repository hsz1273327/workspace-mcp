package task

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueuedBGStatusPredicates(t *testing.T) {
	for _, s := range []BGStatus{BGStatusQueued, BGStatusRunning} {
		if !IsActiveBGStatus(s) {
			t.Fatalf("expected %s to be active", s)
		}
		if IsTerminalBGStatus(s) {
			t.Fatalf("expected %s not to be terminal", s)
		}
	}
	for _, s := range []BGStatus{BGStatusCompleted, BGStatusFailed, BGStatusKilled, BGStatusTimedOut} {
		if IsActiveBGStatus(s) {
			t.Fatalf("expected %s not to be active", s)
		}
		if !IsTerminalBGStatus(s) {
			t.Fatalf("expected %s to be terminal", s)
		}
	}
}

func TestQueuedBG_QueueFullRollbackReleasesSlot(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{MaxBGTasks: 1})
	var canceled atomic.Bool
	info, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix:      "blender",
		Kind:          BGTaskKindBlender,
		Project:       "github.com/test/repo",
		OwnerClientID: "client-a",
		SharedOutput:  true,
		CommandLabel:  "render cube",
		OnCancel:      func() { canceled.Store(true) },
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask failed: %v", err)
	}
	if info.Status != BGStatusQueued || info.OwnerClientID != "client-a" || !info.SharedOutput {
		t.Fatalf("unexpected queued info: %+v", info)
	}

	// Second task must be blocked while first queued task holds the single slot.
	if _, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "blender", Kind: BGTaskKindBlender}); err == nil {
		t.Fatal("expected max_bg_tasks limit error while queued task holds slot")
	}

	// Compensating rollback frees the slot immediately and invokes OnCancel.
	failed, ok := m.FailQueuedBGTask(info.ID, BGStatusFailed, 1, "queue_full")
	if !ok || failed.Status != BGStatusFailed || failed.FinishedAt == nil {
		t.Fatalf("expected queued rollback to terminalize task, got ok=%v info=%+v", ok, failed)
	}
	if !canceled.Load() {
		t.Fatal("expected OnCancel callback to run on rollback")
	}

	// Slot must now be reusable.
	second, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "comfyui", Kind: BGTaskKindComfyUI})
	if err != nil || second.Status != BGStatusQueued {
		t.Fatalf("expected slot to be freed after rollback, err=%v info=%+v", err, second)
	}
}

func TestQueuedBG_KillBeforeStartPreventsExecution(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{MaxBGTasks: 2})
	var canceled atomic.Bool
	info, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix:      "blender",
		Kind:          BGTaskKindBlender,
		Project:       "github.com/test/repo",
		OwnerClientID: "owner-1",
		OnCancel:      func() { canceled.Store(true) },
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask failed: %v", err)
	}

	// Unauthorized client must be rejected before killing.
	_, err = m.KillBGAuthorizedInfo(info.ID, func(got BGTaskInfo) error {
		if got.OwnerClientID != "other" {
			return errors.New("forbidden")
		}
		return nil
	})
	if err == nil {
		t.Fatal("expected authorization error for non-owner")
	}

	// Authorized kill immediately terminalizes queued task.
	killed, err := m.KillBGAuthorizedInfo(info.ID, func(got BGTaskInfo) error {
		if got.OwnerClientID != "owner-1" {
			return errors.New("forbidden")
		}
		return nil
	})
	if err != nil || killed.Status != BGStatusKilled {
		t.Fatalf("expected killed status, got err=%v info=%+v", err, killed)
	}
	if !canceled.Load() {
		t.Fatal("expected OnCancel callback on kill")
	}

	// Dequeue-vs-kill race: StartQueuedBGTask must refuse to start a killed task.
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := m.StartQueuedBGTask(info.ID, cancel, nil); !errors.Is(err, ErrTaskNotQueued) {
		t.Fatalf("expected ErrTaskNotQueued after kill, got %v", err)
	}
}

func TestQueuedBG_ShutdownTerminalizesQueuedTasksImmediately(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{MaxBGTasks: 2})
	var canceled atomic.Bool
	info, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix: "comfyui",
		Kind:     BGTaskKindComfyUI,
		OnCancel: func() { canceled.Store(true) },
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if !m.Drain(ctx) {
		t.Fatal("expected Drain to succeed immediately with only queued tasks")
	}
	if !canceled.Load() {
		t.Fatal("expected OnCancel callback on shutdown")
	}
	polled, err := m.PollBG(info.ID, 0, 1024)
	if err != nil || polled.Task.Status != BGStatusKilled {
		t.Fatalf("expected killed task after Drain, err=%v polled=%+v", err, polled)
	}
	if _, err := m.StartQueuedBGTask(info.ID, func() {}, nil); err == nil {
		t.Fatal("expected StartQueuedBGTask to fail after shutdown")
	}
}
