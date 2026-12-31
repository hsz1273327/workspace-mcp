package publish

import "fmt"

// BatchState represents the explicit lifecycle state of a StagedBatch.
type BatchState uint8

const (
	// StateStaging means Stage is still copying files into the private staging dir.
	StateStaging BatchState = iota + 1
	// StateStaged means all items are staged and fsynced, ready for PublishStaged or Cleanup.
	StateStaged
	// StatePublishing means PublishStaged is executing inside the critical section.
	StatePublishing
	// StateRollingBack means a publish failure (pre-link rejection or mid-publish error)
	// is aborting the attempt and rolling back any moved items/created dirs before cleanup.
	StateRollingBack
	// StateCommitted is an immutable terminal state: targets are durably linked and fsynced.
	StateCommitted
	// StateCleaningUp means staged resource cleanup started and may still have residuals to retry.
	StateCleaningUp
	// StateClosed is an immutable terminal state: all handles are released for a non-committed batch.
	StateClosed
)

func (s BatchState) String() string {
	switch s {
	case StateStaging:
		return "staging"
	case StateStaged:
		return "staged"
	case StatePublishing:
		return "publishing"
	case StateRollingBack:
		return "rolling_back"
	case StateCommitted:
		return "committed"
	case StateCleaningUp:
		return "cleaning_up"
	case StateClosed:
		return "closed"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(s))
	}
}

func (s BatchState) isTerminal() bool {
	return s == StateCommitted || s == StateClosed
}

// Why: Centralizing every permitted lifecycle transition in one explicit table
// prevents scattered boolean flags (cleanupStarted/closed) from drifting into
// illegal combinations (e.g. publish-after-cleanup or rollback-after-commit).
// All non-committed teardown paths must route through StateCleaningUp before
// reaching StateClosed so resources are never marked closed without cleanup.
var validTransitions = map[BatchState]map[BatchState]bool{
	StateStaging: {
		StateStaged:     true,
		StateCleaningUp: true,
	},
	StateStaged: {
		StatePublishing: true,
		StateCleaningUp: true,
	},
	StatePublishing: {
		StateCommitted:   true,
		StateRollingBack: true,
	},
	StateRollingBack: {
		StateCleaningUp: true,
	},
	StateCleaningUp: {
		StateCleaningUp: true,
		StateClosed:     true,
	},
	StateCommitted: {},
	StateClosed:    {},
}

func canTransition(from, to BatchState) bool {
	nexts, ok := validTransitions[from]
	if !ok {
		return false
	}
	return nexts[to]
}

func (b *StagedBatch) transitionTo(next BatchState) error {
	if b == nil {
		return fmt.Errorf("cannot transition nil batch to %s", next)
	}
	if !canTransition(b.state, next) {
		return fmt.Errorf("illegal batch state transition: %s -> %s", b.state, next)
	}
	b.state = next
	return nil
}

// State returns the current explicit lifecycle state of the batch.
// A nil batch is treated as already closed (StateClosed). StagedBatch is a
// single-owner handle; callers must not invoke State concurrently with
// PublishStaged or Cleanup without external synchronization.
func (b *StagedBatch) State() BatchState {
	if b == nil {
		return StateClosed
	}
	return b.state
}
