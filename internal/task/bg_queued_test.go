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

func TestQueuedBG_QueueDepthAndStartSlotDecoupling(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{MaxBGTasks: 1})
	var canceled atomic.Bool
	first, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix:      "blender",
		Kind:          BGTaskKindBlender,
		Project:       "github.com/test/repo",
		OwnerClientID: "client-a",
		SharedOutput:  true,
		CommandLabel:  "render cube",
		MaxQueueDepth: 2,
		OnCancel:      func() { canceled.Store(true) },
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask #1 failed: %v", err)
	}
	// Second task can enqueue even though MaxBGTasks==1 (queue depth is decoupled from running slots).
	second, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix:      "comfyui",
		Kind:          BGTaskKindComfyUI,
		MaxQueueDepth: 2,
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask #2 failed: %v", err)
	}
	// Third task exceeds MaxQueueDepth==2.
	if _, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "comfyui", Kind: BGTaskKindComfyUI, MaxQueueDepth: 2}); err == nil {
		t.Fatal("expected queue depth limit error")
	}

	// Start first task -> acquires the single running slot.
	_, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	running, err := m.StartQueuedBGTask(first.ID, cancelFirst, nil)
	if err != nil || running.Status != BGStatusRunning {
		t.Fatalf("expected first task running, err=%v info=%+v", err, running)
	}
	// Starting second task must fail while first holds the single running slot.
	if _, err := m.StartQueuedBGTask(second.ID, func() {}, nil); err == nil {
		t.Fatal("expected max_bg_tasks error when starting second queued task")
	}
	// Compensating rollback of queued second task frees queue depth and invokes OnCancel.
	failed, ok := m.FailQueuedBGTask(second.ID, BGStatusFailed, 1, "queue_full")
	if !ok || failed.Status != BGStatusFailed || failed.FinishedAt == nil {
		t.Fatalf("expected queued rollback to terminalize task, got ok=%v info=%+v", ok, failed)
	}
	// New task can now enqueue into the freed queue slot.
	third, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "comfyui", Kind: BGTaskKindComfyUI, MaxQueueDepth: 2})
	if err != nil || third.Status != BGStatusQueued {
		t.Fatalf("expected third task to enqueue after rollback, err=%v info=%+v", err, third)
	}
}

func TestQueuedBG_SurvivesRetentionAndPrune(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{
		MaxBGTasks:         2,
		MaxRetainedBGTasks: 1,
		BGTaskRetention:    time.Millisecond,
	})
	queued, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "blender", Kind: BGTaskKindBlender})
	if err != nil {
		t.Fatalf("EnqueueBGTask failed: %v", err)
	}
	fin1, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "blender", Kind: BGTaskKindBlender})
	if err != nil {
		t.Fatalf("EnqueueBGTask fin1 failed: %v", err)
	}
	m.FailQueuedBGTask(fin1.ID, BGStatusFailed, 1, "err1")
	fin2, err := m.EnqueueBGTask(QueuedBGSpec{IDPrefix: "blender", Kind: BGTaskKindBlender})
	if err != nil {
		t.Fatalf("EnqueueBGTask fin2 failed: %v", err)
	}
	m.FailQueuedBGTask(fin2.ID, BGStatusFailed, 1, "err2")

	time.Sleep(5 * time.Millisecond)
	m.mu.Lock()
	m.pruneFinishedLocked()
	_, stillExists := m.tasks[queued.ID]
	m.mu.Unlock()
	if !stillExists {
		t.Fatal("expected live queued task to survive retention expiry and pruning")
	}
}

func TestQueuedBG_PollAndReadLogHonorAuthorizeInfo(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{MaxBGTasks: 2})
	info, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix:      "blender",
		Kind:          BGTaskKindBlender,
		Project:       "github.com/test/repo",
		OwnerClientID: "owner-1",
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask failed: %v", err)
	}
	denyOther := func(got BGTaskInfo) error {
		if got.OwnerClientID != "other" {
			return errors.New("forbidden")
		}
		return nil
	}
	if _, err := m.PollBGWithOptions(info.ID, 0, 1024, WaitBGOptions{AuthorizeInfo: denyOther}); err == nil {
		t.Fatal("expected PollBGWithOptions to enforce AuthorizeInfo")
	}
	if _, err := m.ReadLog(info.ID, ReadLogOptions{AuthorizeInfo: denyOther}); err == nil {
		t.Fatal("expected ReadLog to enforce AuthorizeInfo")
	}
}

func TestQueuedBG_CleanupRunsBeforeDonePublish(t *testing.T) {
	m := NewManager(nil, nil, nil, Limits{MaxBGTasks: 2})
	var cleanupDone atomic.Bool
	info, err := m.EnqueueBGTask(QueuedBGSpec{
		IDPrefix: "blender",
		Kind:     BGTaskKindBlender,
		OnCancel: func() {
			time.Sleep(20 * time.Millisecond)
			cleanupDone.Store(true)
		},
	})
	if err != nil {
		t.Fatalf("EnqueueBGTask failed: %v", err)
	}

	waitDone := make(chan bool, 1)
	go func() {
		_, _ = m.WaitBG(context.Background(), info.ID, 0, 1024, 2*time.Second)
		waitDone <- cleanupDone.Load()
	}()

	time.Sleep(5 * time.Millisecond)
	killed, err := m.KillBG(info.ID)
	if err != nil || killed.Status != BGStatusKilled {
		t.Fatalf("expected killed status, err=%v info=%+v", err, killed)
	}
	if !<-waitDone {
		t.Fatal("expected OnCancel cleanup to complete BEFORE WaitBG woke on doneCh")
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
