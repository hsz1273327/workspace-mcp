package task

import (
	"fmt"
	"testing"
	"time"
)

func TestRound38VerifiedEvidenceBoundedCap(t *testing.T) {
	m := &Manager{
		limits:           Limits{BGTaskRetention: 24 * time.Hour},
		verifiedEvidence: make(map[string]verifiedEvidenceEntry),
	}

	total := maxVerifiedEvidenceEntries + 25
	base := time.Now().Add(-time.Hour)
	for i := 0; i < total; i++ {
		ev := fmt.Sprintf("rev-%04d", i)
		m.mu.Lock()
		key := verifiedEvidenceKey("github.com/org/repo", 1, "review", ev)
		m.verifiedEvidence[key] = verifiedEvidenceEntry{
			recordedAt: base.Add(time.Duration(i) * time.Millisecond),
			taskID:     ev,
		}
		m.pruneVerifiedEvidenceLocked(time.Now())
		m.mu.Unlock()
	}

	m.mu.Lock()
	gotLen := len(m.verifiedEvidence)
	m.mu.Unlock()
	if gotLen != maxVerifiedEvidenceEntries {
		t.Fatalf("expected verifiedEvidence len=%d, got %d", maxVerifiedEvidenceEntries, gotLen)
	}
	if m.hasVerifiedCheckpointEvidence("github.com/org/repo", 1, "review", "rev-0000") {
		t.Fatalf("expected oldest entry rev-0000 to be evicted")
	}
	newest := fmt.Sprintf("rev-%04d", total-1)
	if !m.hasVerifiedCheckpointEvidence("github.com/org/repo", 1, "review", newest) {
		t.Fatalf("expected newest entry %s to remain cached", newest)
	}
}

func TestRound38VerifiedEvidenceEvictedWithTaskRetentionAndCap(t *testing.T) {
	m := &Manager{
		limits: Limits{
			BGTaskRetention:    10 * time.Minute,
			MaxRetainedBGTasks: 1,
		},
		tasks:            make(map[string]*bgTask),
		verifiedEvidence: make(map[string]verifiedEvidenceEntry),
	}

	oldFin := time.Now().Add(-20 * time.Minute)
	recentFin1 := time.Now().Add(-2 * time.Minute)
	recentFin2 := time.Now().Add(-1 * time.Minute)

	m.tasks["rev-expired"] = &bgTask{
		info: BGTaskInfo{ID: "rev-expired", Status: BGStatusCompleted, StartedAt: oldFin, FinishedAt: &oldFin},
	}
	m.tasks["rev-evicted"] = &bgTask{
		info: BGTaskInfo{ID: "rev-evicted", Status: BGStatusCompleted, StartedAt: recentFin1, FinishedAt: &recentFin1},
	}
	m.tasks["rev-kept"] = &bgTask{
		info: BGTaskInfo{ID: "rev-kept", Status: BGStatusCompleted, StartedAt: recentFin2, FinishedAt: &recentFin2},
	}

	m.recordVerifiedCheckpointEvidence("github.com/org/repo", 7, "review", "rev-expired")
	m.recordVerifiedCheckpointEvidence("github.com/org/repo", 7, "review", "rev-evicted")
	m.recordVerifiedCheckpointEvidence("github.com/org/repo", 7, "review", "rev-kept")

	m.mu.Lock()
	m.pruneFinishedLocked()
	m.mu.Unlock()

	if m.hasVerifiedCheckpointEvidence("github.com/org/repo", 7, "review", "rev-expired") {
		t.Fatalf("expected rev-expired evidence to be invalidated on retention expiry")
	}
	if m.hasVerifiedCheckpointEvidence("github.com/org/repo", 7, "review", "rev-evicted") {
		t.Fatalf("expected rev-evicted evidence to be invalidated on MaxRetainedBGTasks eviction")
	}
	if !m.hasVerifiedCheckpointEvidence("github.com/org/repo", 7, "review", "rev-kept") {
		t.Fatalf("expected rev-kept evidence to remain valid")
	}
}

func TestRound38VerifiedEvidenceExpiresOnLookup(t *testing.T) {
	m := &Manager{
		limits:           Limits{BGTaskRetention: time.Minute},
		verifiedEvidence: make(map[string]verifiedEvidenceEntry),
	}
	key := verifiedEvidenceKey("github.com/org/repo", 9, "test", "bg-old")
	m.verifiedEvidence[key] = verifiedEvidenceEntry{
		recordedAt: time.Now().Add(-5 * time.Minute),
		taskID:     "bg-old",
	}

	if m.hasVerifiedCheckpointEvidence("github.com/org/repo", 9, "test", "bg-old") {
		t.Fatalf("expected expired verifiedEvidence entry to be rejected on lookup")
	}
	m.mu.Lock()
	_, stillPresent := m.verifiedEvidence[key]
	m.mu.Unlock()
	if stillPresent {
		t.Fatalf("expected expired verifiedEvidence entry to be deleted on lookup")
	}
}
