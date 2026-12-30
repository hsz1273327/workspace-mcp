package task

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/hsz1273327/workspace-mcp/internal/workflow"
)

const maxReviewLessonCounterEntries = 1024

type reviewLessonCounterEntry struct {
	count     int
	updatedAt time.Time
}

func reviewLessonCounterKey(project, branch string) string {
	normProj := strings.Trim(filepath.ToSlash(strings.TrimSpace(project)), "/")
	normBranch := workflow.NormalizeBranchRef(branch)
	if normProj == "" || normBranch == "" {
		return ""
	}
	return fmt.Sprintf("%s|%s", normProj, normBranch)
}

// ReviewLessonReminderInterval returns the configured per-branch diff/full
// review reminder cadence (0 means disabled).
func (m *Manager) ReviewLessonReminderInterval() int {
	if m == nil || m.limits.ReviewLessonReminderInterval <= 0 {
		return 0
	}
	return m.limits.ReviewLessonReminderInterval
}

// RecordReviewRound increments the bounded in-memory diff/full review counter
// for (project, branch) and reports whether this round hits the configured
// lesson-summary reminder interval (count % interval == 0).
//
// Why: Kept as a bounded in-memory map on Manager (evicting the oldest entry
// above 1024 branches and clearing on branch_delete) so soft guidance never
// introduces disk-lock contention or unbounded memory growth.
func (m *Manager) RecordReviewRound(project, branch string) (int, bool) {
	if m == nil || !m.limits.WorkflowGuidanceEnabled || m.limits.ReviewLessonReminderInterval <= 0 {
		return 0, false
	}
	key := reviewLessonCounterKey(project, branch)
	if key == "" {
		return 0, false
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if m.reviewLessonCounters == nil {
		m.reviewLessonCounters = make(map[string]reviewLessonCounterEntry)
	}
	entry, exists := m.reviewLessonCounters[key]
	if !exists && len(m.reviewLessonCounters) >= maxReviewLessonCounterEntries {
		evictOldestReviewLessonCounterLocked(m.reviewLessonCounters)
	}
	entry.count++
	entry.updatedAt = time.Now()
	m.reviewLessonCounters[key] = entry
	return entry.count, entry.count%m.limits.ReviewLessonReminderInterval == 0
}

// ResetReviewRoundCounter clears any tracked review-round count for (project, branch).
func (m *Manager) ResetReviewRoundCounter(project, branch string) {
	if m == nil {
		return
	}
	key := reviewLessonCounterKey(project, branch)
	if key == "" {
		return
	}
	m.mu.Lock()
	delete(m.reviewLessonCounters, key)
	m.mu.Unlock()
}

func evictOldestReviewLessonCounterLocked(entries map[string]reviewLessonCounterEntry) {
	var oldestKey string
	var oldestTime time.Time
	for k, v := range entries {
		if oldestKey == "" || v.updatedAt.Before(oldestTime) || (v.updatedAt.Equal(oldestTime) && k < oldestKey) {
			oldestKey = k
			oldestTime = v.updatedAt
		}
	}
	if oldestKey != "" {
		delete(entries, oldestKey)
	}
}
